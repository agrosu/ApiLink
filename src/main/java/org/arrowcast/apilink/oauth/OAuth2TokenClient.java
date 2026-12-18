package org.arrowcast.apilink.oauth;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.util.Base64;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.OptionalLong;
import java.util.Set;
import java.util.regex.Pattern;

import org.arrowcast.apilink.config.ApiLinkProperties;
import org.arrowcast.apilink.http.BoundedStreamReader;
import org.arrowcast.apilink.http.SharedHttpClientConfig;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.util.MultiValueMap;
import org.springframework.web.client.RestClient;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

/**
 * Always-on RFC 6749 OAuth 2.0 token endpoint client supporting authorization-code
 * exchanges, refresh-token grants, and client-credentials grants over the dedicated
 * OAuth Apache HttpClient 5 pool (zero database dependencies).
 */
@Component
public class OAuth2TokenClient {

    public static final int MAX_TOKEN_RESPONSE_BYTES = 262_144;
    public static final long DEFAULT_EXPIRES_IN_SECONDS = 3_600L;
    public static final long MAX_EXPIRES_IN_SECONDS = 315_360_000L; // 10 years
    public static final long DEFAULT_RETRY_AFTER_SECONDS = 60L;
    public static final long MAX_RETRY_AFTER_SECONDS = 3_600L;

    private static final long MIN_EPOCH_SECONDS = 1_000_000_000L;
    private static final long MAX_EPOCH_SECONDS = 9_999_999_999L;

    private static final Pattern TOKEN_TYPE_PATTERN = Pattern.compile("^[!#$%&'*+\\-.^_`|~0-9a-zA-Z]{1,32}$");

    // Only a rejected grant is a dead connection. invalid_client / unauthorized_client mean the
    // gateway's own client configuration is wrong (rotated secret, wrong client-auth-method); the
    // stored grant is usually still valid, so they are classified as client-config errors below.
    private static final Set<String> PERMANENT_REAUTH_ERRORS = Set.of(
            "invalid_grant"
    );
    private static final Set<String> PERMANENT_CLIENT_CONFIG_ERRORS = Set.of(
            "invalid_client",
            "unauthorized_client",
            "invalid_scope",
            "unsupported_grant_type",
            "invalid_request"
    );
    private static final Set<String> RESERVED_FORM_KEYS = Set.of(
            "grant_type", "code", "redirect_uri", "code_verifier",
            "refresh_token", "client_id", "client_secret", "scope"
    );

    private final ApiLinkProperties properties;
    private final SharedHttpClientConfig.ServiceRestClients serviceRestClients;
    private final BoundedStreamReader boundedStreamReader;
    private final ObjectMapper objectMapper;
    private final Clock clock;

    @Autowired
    public OAuth2TokenClient(
            ApiLinkProperties properties,
            SharedHttpClientConfig.ServiceRestClients serviceRestClients,
            BoundedStreamReader boundedStreamReader,
            ObjectMapper objectMapper
    ) {
        this(properties, serviceRestClients, boundedStreamReader, objectMapper, Clock.systemUTC());
    }

    OAuth2TokenClient(
            ApiLinkProperties properties,
            SharedHttpClientConfig.ServiceRestClients serviceRestClients,
            BoundedStreamReader boundedStreamReader,
            ObjectMapper objectMapper,
            Clock clock
    ) {
        this.properties = Objects.requireNonNull(properties, "properties must not be null");
        this.serviceRestClients = Objects.requireNonNull(serviceRestClients, "serviceRestClients must not be null");
        this.boundedStreamReader = Objects.requireNonNull(boundedStreamReader, "boundedStreamReader must not be null");
        this.objectMapper = Objects.requireNonNull(objectMapper, "objectMapper must not be null");
        this.clock = Objects.requireNonNull(clock, "clock must not be null");
    }

    public TokenResponse exchangeAuthorizationCode(
            String serviceId,
            String code,
            String redirectUri,
            String codeVerifier
    ) {
        ApiLinkProperties.AuthConfig auth = requireOAuthAuthConfig(serviceId);
        MultiValueMap<String, String> form = new LinkedMultiValueMap<>();
        form.add("grant_type", "authorization_code");
        form.add("code", code);
        form.add("redirect_uri", redirectUri);
        if (codeVerifier != null && !codeVerifier.isBlank()) {
            form.add("code_verifier", codeVerifier);
        }
        return executeTokenRequest(serviceId, auth, form);
    }

    public TokenResponse refreshAccessToken(String serviceId, String refreshToken) {
        ApiLinkProperties.AuthConfig auth = requireOAuthAuthConfig(serviceId);
        MultiValueMap<String, String> form = new LinkedMultiValueMap<>();
        form.add("grant_type", "refresh_token");
        form.add("refresh_token", refreshToken);
        return executeTokenRequest(serviceId, auth, form);
    }

    public TokenResponse requestClientCredentialsToken(String serviceId) {
        ApiLinkProperties.AuthConfig auth = requireClientCredentialsAuthConfig(serviceId);
        String method = auth.effectiveClientAuthMethod();
        if (!"client_secret_basic".equals(method) && !"client_secret_post".equals(method)) {
            throw new IllegalStateException(
                    "Unsupported OAuth client_auth_method for oauth2-client-credentials: " + method);
        }
        MultiValueMap<String, String> form = new LinkedMultiValueMap<>();
        form.add("grant_type", "client_credentials");
        if (!auth.scopes().isEmpty()) {
            form.add("scope", String.join(auth.effectiveScopeDelimiter(), auth.scopes()));
        }
        return executeTokenRequest(serviceId, auth, form);
    }

    private TokenResponse executeTokenRequest(
            String serviceId,
            ApiLinkProperties.AuthConfig auth,
            MultiValueMap<String, String> form
    ) {
        String method = auth.effectiveClientAuthMethod();
        String basicAuthHeader = null;
        switch (method) {
            case "client_secret_basic" -> {
                String encodedId = URLEncoder.encode(auth.clientId(), StandardCharsets.UTF_8);
                String encodedSecret = URLEncoder.encode(auth.clientSecret(), StandardCharsets.UTF_8);
                String raw = encodedId + ":" + encodedSecret;
                basicAuthHeader = "Basic " + Base64.getEncoder().encodeToString(raw.getBytes(StandardCharsets.UTF_8));
            }
            case "client_secret_post" -> {
                form.add("client_id", auth.clientId());
                form.add("client_secret", auth.clientSecret());
            }
            case "none" -> form.add("client_id", auth.clientId());
            default -> throw new IllegalStateException("Unsupported OAuth client_auth_method: " + method);
        }

        for (Map.Entry<String, String> extra : auth.extraTokenParams().entrySet()) {
            if (extra.getKey() != null
                    && !RESERVED_FORM_KEYS.contains(extra.getKey().toLowerCase(Locale.ROOT))
                    && extra.getValue() != null) {
                form.add(extra.getKey(), extra.getValue());
            }
        }

        RestClient client = serviceRestClients.oauthClient(serviceId);
        RestClient.RequestBodySpec requestSpec = client.post()
                .uri(auth.tokenUrl())
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .accept(MediaType.APPLICATION_JSON);
        if (basicAuthHeader != null) {
            requestSpec = requestSpec.header(HttpHeaders.AUTHORIZATION, basicAuthHeader);
        }

        RawTokenHttpResponse rawResponse;
        try {
            rawResponse = requestSpec
                    .body(form)
                    .exchange((req, res) -> {
                        int status = res.getStatusCode().value();
                        String retryAfter = res.getHeaders().getFirst(HttpHeaders.RETRY_AFTER);
                        String rateLimitReset = firstNonBlank(
                                res.getHeaders().getFirst("X-Rate-Limit-Reset"),
                                res.getHeaders().getFirst("X-RateLimit-Reset")
                        );
                        byte[] bodyBytes = boundedStreamReader.read(
                                res.getBody(), res.getHeaders().getContentLength(), MAX_TOKEN_RESPONSE_BYTES);
                        return new RawTokenHttpResponse(status, retryAfter, rateLimitReset, bodyBytes);
                    });
        } catch (RuntimeException ex) {
            throw TokenExchangeException.transientFailure("token_endpoint_io_error", ex);
        }

        if (rawResponse == null) {
            throw TokenExchangeException.transientFailure("empty_token_response", null);
        }

        if (rawResponse.status() == 429) {
            long retryAfter = resolveRetryAfterSeconds(
                    rawResponse.retryAfterHeader(), rawResponse.rateLimitResetHeader(), clock);
            throw TokenExchangeException.rateLimited(retryAfter);
        }

        if (rawResponse.status() >= 500) {
            throw TokenExchangeException.transientFailure("upstream_http_" + rawResponse.status(), null);
        }

        JsonNode json = parseJsonOrFail(rawResponse.bodyBytes(), rawResponse.status());

        if (rawResponse.status() < 200 || rawResponse.status() >= 300) {
            String errorCode = extractBoundedErrorCode(json, "upstream_http_" + rawResponse.status());
            if (PERMANENT_REAUTH_ERRORS.contains(errorCode)) {
                throw TokenExchangeException.permanentReauth(errorCode);
            }
            if (PERMANENT_CLIENT_CONFIG_ERRORS.contains(errorCode)) {
                throw TokenExchangeException.permanentClientConfig(errorCode);
            }
            throw TokenExchangeException.transientFailure(errorCode, null);
        }

        String accessToken = textOrNull(json, "access_token");
        if (accessToken == null || accessToken.isBlank()) {
            throw TokenExchangeException.transientFailure("missing_access_token", null);
        }
        if (containsControlChar(accessToken)) {
            throw TokenExchangeException.transientFailure("invalid_access_token", null);
        }

        String refreshToken = textOrNull(json, "refresh_token");
        if (refreshToken != null && containsControlChar(refreshToken)) {
            throw TokenExchangeException.transientFailure("invalid_refresh_token", null);
        }
        String tokenType = textOrNull(json, "token_type");
        if (tokenType == null || tokenType.isBlank()) {
            tokenType = "Bearer";
        } else {
            tokenType = tokenType.trim();
            if (!TOKEN_TYPE_PATTERN.matcher(tokenType).matches()) {
                throw TokenExchangeException.transientFailure("invalid_token_type", null);
            }
        }
        String scope = textOrNull(json, "scope");

        Instant now = clock.instant();
        long expiresIn = longOrDefault(json, "expires_in", DEFAULT_EXPIRES_IN_SECONDS);
        long boundedExpiresIn = expiresIn > 0
                ? Math.min(expiresIn, MAX_EXPIRES_IN_SECONDS)
                : DEFAULT_EXPIRES_IN_SECONDS;
        Instant accessExpiresAt = now.plusSeconds(boundedExpiresIn);

        Instant refreshExpiresAt = null;
        long refreshExpiresIn = longOrDefault(json, "refresh_token_expires_in", -1L);
        if (refreshExpiresIn <= 0) {
            refreshExpiresIn = longOrDefault(json, "x_refresh_token_expires_in", -1L);
        }
        if (refreshExpiresIn > 0) {
            refreshExpiresAt = now.plusSeconds(Math.min(refreshExpiresIn, MAX_EXPIRES_IN_SECONDS));
        }

        return new TokenResponse(
                accessToken,
                refreshToken,
                tokenType,
                scope,
                accessExpiresAt,
                refreshExpiresAt
        );
    }

    private JsonNode parseJsonOrFail(byte[] bodyBytes, int statusCode) {
        if (bodyBytes == null || bodyBytes.length == 0) {
            throw TokenExchangeException.transientFailure("empty_body_http_" + statusCode, null);
        }
        try {
            return objectMapper.readTree(bodyBytes);
        } catch (RuntimeException ex) {
            throw TokenExchangeException.transientFailure("malformed_token_json", ex);
        }
    }

    private ApiLinkProperties.AuthConfig requireOAuthAuthConfig(String serviceId) {
        ApiLinkProperties.ServiceConfig service = properties.services().get(serviceId);
        if (service == null || service.auth() == null || !service.auth().isOAuth2AuthorizationCode()) {
            throw new IllegalArgumentException(
                    "Service '" + serviceId + "' is not configured for oauth2-authorization-code");
        }
        return service.auth();
    }

    private ApiLinkProperties.AuthConfig requireClientCredentialsAuthConfig(String serviceId) {
        ApiLinkProperties.ServiceConfig service = properties.services().get(serviceId);
        if (service == null || service.auth() == null || !service.auth().isOAuth2ClientCredentials()) {
            throw new IllegalArgumentException(
                    "Service '" + serviceId + "' is not configured for oauth2-client-credentials");
        }
        return service.auth();
    }

    private static String extractBoundedErrorCode(JsonNode json, String fallback) {
        String code = textOrNull(json, "error");
        if (code == null || code.isBlank()) {
            return fallback;
        }
        String cleaned = code.replace('\r', ' ').replace('\n', ' ').trim();
        return cleaned.length() > 64 ? cleaned.substring(0, 64) : cleaned;
    }

    private static String textOrNull(JsonNode node, String field) {
        if (node == null || !node.isObject() || !node.has(field)) {
            return null;
        }
        JsonNode value = node.get(field);
        if (value == null || value.isNull() || !value.isValueNode()) {
            return null;
        }
        return value.asString();
    }

    private static long longOrDefault(JsonNode node, String field, long defaultValue) {
        if (node == null || !node.isObject() || !node.has(field)) {
            return defaultValue;
        }
        JsonNode value = node.get(field);
        if (value == null || value.isNull() || !value.isValueNode()) {
            return defaultValue;
        }
        if (value.isNumber()) {
            return value.longValue();
        }
        try {
            return Long.parseLong(value.asString().trim());
        } catch (RuntimeException ex) {
            return defaultValue;
        }
    }

    private static boolean containsControlChar(String value) {
        for (int i = 0; i < value.length(); i++) {
            char ch = value.charAt(i);
            if (ch <= 0x1F || ch == 0x7F) {
                return true;
            }
        }
        return false;
    }

    public static long parseRetryAfterSeconds(String headerValue, Clock clock) {
        return tryParseRetryAfterSeconds(headerValue, clock).orElse(DEFAULT_RETRY_AFTER_SECONDS);
    }

    public static OptionalLong tryParseRetryAfterSeconds(String headerValue, Clock clock) {
        if (headerValue == null || headerValue.isBlank()) {
            return OptionalLong.empty();
        }
        String trimmed = headerValue.trim();
        try {
            long seconds = Long.parseLong(trimmed);
            return OptionalLong.of(clampRetryAfter(seconds));
        } catch (NumberFormatException ignored) {
            // Try HTTP-date format
        }
        try {
            Instant target = ZonedDateTime.parse(trimmed, DateTimeFormatter.RFC_1123_DATE_TIME).toInstant();
            long seconds = Duration.between(clock.instant(), target).getSeconds();
            return OptionalLong.of(clampRetryAfter(seconds));
        } catch (RuntimeException ignored) {
            return OptionalLong.empty();
        }
    }

    public static OptionalLong tryParseEpochResetSeconds(String headerValue, Clock clock) {
        if (headerValue == null || headerValue.isBlank()) {
            return OptionalLong.empty();
        }
        String trimmed = headerValue.trim();
        long epochSeconds;
        try {
            epochSeconds = Long.parseLong(trimmed);
        } catch (NumberFormatException ex) {
            return OptionalLong.empty();
        }
        if (epochSeconds < MIN_EPOCH_SECONDS || epochSeconds > MAX_EPOCH_SECONDS) {
            return OptionalLong.empty();
        }
        long delta = epochSeconds - clock.instant().getEpochSecond();
        return OptionalLong.of(clampRetryAfter(delta));
    }

    public static long resolveRetryAfterSeconds(
            String retryAfterHeader,
            String rateLimitResetHeader,
            Clock clock
    ) {
        OptionalLong fromRetryAfter = tryParseRetryAfterSeconds(retryAfterHeader, clock);
        if (fromRetryAfter.isPresent()) {
            return fromRetryAfter.getAsLong();
        }
        OptionalLong fromEpochReset = tryParseEpochResetSeconds(rateLimitResetHeader, clock);
        if (fromEpochReset.isPresent()) {
            return fromEpochReset.getAsLong();
        }
        return DEFAULT_RETRY_AFTER_SECONDS;
    }

    private static long clampRetryAfter(long seconds) {
        if (seconds < 1L) {
            return 1L;
        }
        return Math.min(seconds, MAX_RETRY_AFTER_SECONDS);
    }

    private static String firstNonBlank(String primary, String fallback) {
        if (primary != null && !primary.isBlank()) {
            return primary;
        }
        return (fallback != null && !fallback.isBlank()) ? fallback : null;
    }

    private record RawTokenHttpResponse(
            int status,
            String retryAfterHeader,
            String rateLimitResetHeader,
            byte[] bodyBytes
    ) {
    }

    public record TokenResponse(
            String accessToken,
            String refreshToken,
            String tokenType,
            String scopes,
            Instant accessTokenExpiresAt,
            Instant refreshTokenExpiresAt
    ) {
        @Override
        public String toString() {
            return "TokenResponse[accessToken=[REDACTED], hasRefreshToken="
                    + (refreshToken != null && !refreshToken.isBlank())
                    + ", tokenType=" + tokenType
                    + ", accessTokenExpiresAt=" + accessTokenExpiresAt + "]";
        }
    }

    public static final class TokenExchangeException extends RuntimeException {

        private final String errorCode;
        private final boolean permanentReauthRequired;
        private final boolean permanentClientConfigError;
        private final boolean rateLimited;
        private final long retryAfterSeconds;

        private TokenExchangeException(
                String errorCode,
                boolean permanentReauthRequired,
                boolean permanentClientConfigError,
                boolean rateLimited,
                long retryAfterSeconds,
                Throwable cause
        ) {
            super("OAuth token exchange failed: " + errorCode, cause);
            this.errorCode = errorCode;
            this.permanentReauthRequired = permanentReauthRequired;
            this.permanentClientConfigError = permanentClientConfigError;
            this.rateLimited = rateLimited;
            this.retryAfterSeconds = retryAfterSeconds;
        }

        public static TokenExchangeException permanentReauth(String errorCode) {
            return new TokenExchangeException(
                    errorCode,
                    true,
                    PERMANENT_CLIENT_CONFIG_ERRORS.contains(errorCode),
                    false,
                    0L,
                    null
            );
        }

        public static TokenExchangeException permanentClientConfig(String errorCode) {
            return new TokenExchangeException(errorCode, false, true, false, 0L, null);
        }

        public static TokenExchangeException rateLimited(long retryAfterSeconds) {
            return new TokenExchangeException(
                    "upstream_429", false, false, true, Math.max(1L, retryAfterSeconds), null);
        }

        public static TokenExchangeException transientFailure(String errorCode, Throwable cause) {
            return new TokenExchangeException(errorCode, false, false, false, 0L, cause);
        }

        public String errorCode() {
            return errorCode;
        }

        public boolean isPermanentReauthRequired() {
            return permanentReauthRequired;
        }

        public boolean isPermanentClientConfigError() {
            return permanentClientConfigError;
        }

        public boolean isRateLimited() {
            return rateLimited;
        }

        public long retryAfterSeconds() {
            return retryAfterSeconds;
        }
    }
}
