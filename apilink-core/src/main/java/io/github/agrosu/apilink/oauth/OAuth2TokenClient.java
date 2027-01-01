package io.github.agrosu.apilink.oauth;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.util.Base64;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.OptionalLong;
import java.util.Set;
import java.util.regex.Pattern;

import io.github.agrosu.apilink.config.ApiLinkProperties;
import io.github.agrosu.apilink.http.BoundedStreamReader;
import io.github.agrosu.apilink.http.OutboundHeaderPolicy;
import io.github.agrosu.apilink.http.SharedHttpClientConfig;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.util.MultiValueMap;
import org.springframework.web.client.RestClient;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

@Component
public class OAuth2TokenClient {

	public static final int MAX_TOKEN_RESPONSE_BYTES = 262_144;

	public static final long DEFAULT_EXPIRES_IN_SECONDS = 3_600L;

	public static final long MAX_EXPIRES_IN_SECONDS = 315_360_000L;

	public static final long DEFAULT_RETRY_AFTER_SECONDS = OutboundHeaderPolicy.DEFAULT_RETRY_AFTER_SECONDS;

	public static final long MAX_RETRY_AFTER_SECONDS = OutboundHeaderPolicy.MAX_RETRY_AFTER_SECONDS;

	private static final Pattern TOKEN_TYPE_PATTERN = Pattern.compile("^[!#$%&'*+\\-.^_`|~0-9a-zA-Z]{1,32}$");

	private static final Set<String> PERMANENT_REAUTH_ERRORS = Set.of("invalid_grant");

	private static final Set<String> PERMANENT_CLIENT_CONFIG_ERRORS = Set.of("invalid_client", "unauthorized_client",
			"invalid_scope", "unsupported_grant_type", "invalid_request");

	private static final Set<String> RESERVED_FORM_KEYS = Set.of("grant_type", "code", "redirect_uri", "code_verifier",
			"refresh_token", "client_id", "client_secret", "scope");

	private final ApiLinkProperties properties;

	private final SharedHttpClientConfig.ServiceRestClients serviceRestClients;

	private final BoundedStreamReader boundedStreamReader;

	private final ObjectMapper objectMapper;

	private final Clock clock;

	@Autowired
	public OAuth2TokenClient(ApiLinkProperties properties, SharedHttpClientConfig.ServiceRestClients serviceRestClients,
			BoundedStreamReader boundedStreamReader, ObjectMapper objectMapper) {
		this(properties, serviceRestClients, boundedStreamReader, objectMapper, Clock.systemUTC());
	}

	OAuth2TokenClient(ApiLinkProperties properties, SharedHttpClientConfig.ServiceRestClients serviceRestClients,
			BoundedStreamReader boundedStreamReader, ObjectMapper objectMapper, Clock clock) {
		this.properties = Objects.requireNonNull(properties, "properties must not be null");
		this.serviceRestClients = Objects.requireNonNull(serviceRestClients, "serviceRestClients must not be null");
		this.boundedStreamReader = Objects.requireNonNull(boundedStreamReader, "boundedStreamReader must not be null");
		this.objectMapper = Objects.requireNonNull(objectMapper, "objectMapper must not be null");
		this.clock = Objects.requireNonNull(clock, "clock must not be null");
	}

	public TokenResponse exchangeAuthorizationCode(String serviceId, String code, String redirectUri,
			String codeVerifier) {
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

	private TokenResponse executeTokenRequest(String serviceId, ApiLinkProperties.AuthConfig auth,
			MultiValueMap<String, String> form) {
		String basicAuthHeader = applyClientAuthentication(auth, form);
		appendExtraTokenParams(auth, form);

		RawTokenHttpResponse rawResponse = sendTokenRequest(serviceId, auth.tokenUrl(), basicAuthHeader, form);
		validateTransportHttpStatus(rawResponse);

		JsonNode json = parseJsonOrFail(rawResponse.bodyBytes(), rawResponse.status());
		if (rawResponse.status() < 200 || rawResponse.status() >= 300) {
			throw classifyErrorPayload(json, rawResponse.status());
		}
		return parseSuccessTokenResponse(json);
	}

	private static String applyClientAuthentication(ApiLinkProperties.AuthConfig auth,
			MultiValueMap<String, String> form) {
		String method = auth.effectiveClientAuthMethod();
		return switch (method) {
			case "client_secret_basic" -> buildBasicAuthHeader(auth.clientId(), auth.clientSecret());
			case "client_secret_post" -> {
				form.add("client_id", auth.clientId());
				form.add("client_secret", auth.clientSecret());
				yield null;
			}
			case "none" -> {
				form.add("client_id", auth.clientId());
				yield null;
			}
			default -> throw new IllegalStateException("Unsupported OAuth client_auth_method: " + method);
		};
	}

	private static String buildBasicAuthHeader(String clientId, String clientSecret) {
		String encodedId = URLEncoder.encode(clientId, StandardCharsets.UTF_8);
		String encodedSecret = URLEncoder.encode(clientSecret, StandardCharsets.UTF_8);
		String raw = encodedId + ":" + encodedSecret;
		return "Basic " + Base64.getEncoder().encodeToString(raw.getBytes(StandardCharsets.UTF_8));
	}

	private static void appendExtraTokenParams(ApiLinkProperties.AuthConfig auth, MultiValueMap<String, String> form) {
		for (Map.Entry<String, String> extra : auth.extraTokenParams().entrySet()) {
			String key = extra.getKey();
			if (key != null && !RESERVED_FORM_KEYS.contains(key.toLowerCase(Locale.ROOT)) && extra.getValue() != null) {
				form.add(key, extra.getValue());
			}
		}
	}

	private RawTokenHttpResponse sendTokenRequest(String serviceId, String tokenUrl, String basicAuthHeader,
			MultiValueMap<String, String> form) {
		RestClient client = serviceRestClients.oauthClient(serviceId);
		RestClient.RequestBodySpec requestSpec = client.post()
			.uri(tokenUrl)
			.contentType(MediaType.APPLICATION_FORM_URLENCODED)
			.accept(MediaType.APPLICATION_JSON);
		if (basicAuthHeader != null) {
			requestSpec = requestSpec.header(HttpHeaders.AUTHORIZATION, basicAuthHeader);
		}
		try {
			return requestSpec.body(form).exchange((req, res) -> {
				int status = res.getStatusCode().value();
				String retryAfter = res.getHeaders().getFirst(HttpHeaders.RETRY_AFTER);
				String rateLimitReset = firstNonBlank(res.getHeaders().getFirst("X-Rate-Limit-Reset"),
						res.getHeaders().getFirst("X-RateLimit-Reset"));
				byte[] bodyBytes = boundedStreamReader.read(res.getBody(), res.getHeaders().getContentLength(),
						MAX_TOKEN_RESPONSE_BYTES);
				return new RawTokenHttpResponse(status, retryAfter, rateLimitReset, bodyBytes);
			});
		}
		catch (RuntimeException ex) {
			throw TokenExchangeException.transientFailure("token_endpoint_io_error", ex);
		}
	}

	private void validateTransportHttpStatus(RawTokenHttpResponse rawResponse) {
		if (rawResponse == null) {
			throw TokenExchangeException.transientFailure("empty_token_response", null);
		}
		if (rawResponse.status() == 429) {
			long retryAfter = resolveRetryAfterSeconds(rawResponse.retryAfterHeader(),
					rawResponse.rateLimitResetHeader(), clock);
			throw TokenExchangeException.rateLimited(retryAfter);
		}
		if (rawResponse.status() >= 500) {
			throw TokenExchangeException.transientFailure("upstream_http_" + rawResponse.status(), null);
		}
	}

	private static TokenExchangeException classifyErrorPayload(JsonNode json, int status) {
		String errorCode = extractBoundedErrorCode(json, "upstream_http_" + status);
		if (PERMANENT_REAUTH_ERRORS.contains(errorCode)) {
			return TokenExchangeException.permanentReauth(errorCode);
		}
		if (PERMANENT_CLIENT_CONFIG_ERRORS.contains(errorCode)) {
			return TokenExchangeException.permanentClientConfig(errorCode);
		}
		return TokenExchangeException.transientFailure(errorCode, null);
	}

	private TokenResponse parseSuccessTokenResponse(JsonNode json) {
		String accessToken = extractValidatedAccessToken(json);
		String refreshToken = extractValidatedRefreshToken(json);
		String tokenType = extractValidatedTokenType(json);
		String scope = textOrNull(json, "scope");

		Instant now = clock.instant();
		Instant accessExpiresAt = resolveAccessExpiresAt(json, now);
		Instant refreshExpiresAt = resolveRefreshExpiresAt(json, now);
		return new TokenResponse(accessToken, refreshToken, tokenType, scope, accessExpiresAt, refreshExpiresAt);
	}

	private static String extractValidatedAccessToken(JsonNode json) {
		String accessToken = textOrNull(json, "access_token");
		if (accessToken == null || accessToken.isBlank()) {
			throw TokenExchangeException.transientFailure("missing_access_token", null);
		}
		if (containsControlChar(accessToken)) {
			throw TokenExchangeException.transientFailure("invalid_access_token", null);
		}
		return accessToken;
	}

	private static String extractValidatedRefreshToken(JsonNode json) {
		String refreshToken = textOrNull(json, "refresh_token");
		if (refreshToken != null && containsControlChar(refreshToken)) {
			throw TokenExchangeException.transientFailure("invalid_refresh_token", null);
		}
		return refreshToken;
	}

	private static String extractValidatedTokenType(JsonNode json) {
		String tokenType = textOrNull(json, "token_type");
		if (tokenType == null || tokenType.isBlank()) {
			return "Bearer";
		}
		String trimmed = tokenType.trim();
		if (!TOKEN_TYPE_PATTERN.matcher(trimmed).matches()) {
			throw TokenExchangeException.transientFailure("invalid_token_type", null);
		}
		return trimmed;
	}

	private static Instant resolveAccessExpiresAt(JsonNode json, Instant now) {
		long expiresIn = longOrDefault(json, "expires_in", DEFAULT_EXPIRES_IN_SECONDS);
		long bounded = expiresIn > 0 ? Math.min(expiresIn, MAX_EXPIRES_IN_SECONDS) : DEFAULT_EXPIRES_IN_SECONDS;
		return now.plusSeconds(bounded);
	}

	private static Instant resolveRefreshExpiresAt(JsonNode json, Instant now) {
		long refreshExpiresIn = longOrDefault(json, "refresh_token_expires_in", -1L);
		if (refreshExpiresIn <= 0) {
			refreshExpiresIn = longOrDefault(json, "x_refresh_token_expires_in", -1L);
		}
		if (refreshExpiresIn <= 0) {
			return null;
		}
		return now.plusSeconds(Math.min(refreshExpiresIn, MAX_EXPIRES_IN_SECONDS));
	}

	private JsonNode parseJsonOrFail(byte[] bodyBytes, int statusCode) {
		if (bodyBytes == null || bodyBytes.length == 0) {
			throw TokenExchangeException.transientFailure("empty_body_http_" + statusCode, null);
		}
		try {
			return objectMapper.readTree(bodyBytes);
		}
		catch (RuntimeException ex) {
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
		}
		catch (RuntimeException ex) {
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
		return OutboundHeaderPolicy.parseRetryAfterSeconds(headerValue, clock);
	}

	public static OptionalLong tryParseRetryAfterSeconds(String headerValue, Clock clock) {
		return OutboundHeaderPolicy.tryParseRetryAfterSeconds(headerValue, clock);
	}

	public static OptionalLong tryParseEpochResetSeconds(String headerValue, Clock clock) {
		return OutboundHeaderPolicy.tryParseEpochResetSeconds(headerValue, clock);
	}

	public static long resolveRetryAfterSeconds(String retryAfterHeader, String rateLimitResetHeader, Clock clock) {
		return OutboundHeaderPolicy.resolveRetryAfterSeconds(retryAfterHeader, rateLimitResetHeader, clock);
	}

	private static String firstNonBlank(String primary, String fallback) {
		if (primary != null && !primary.isBlank()) {
			return primary;
		}
		return (fallback != null && !fallback.isBlank()) ? fallback : null;
	}

	private record RawTokenHttpResponse(int status, String retryAfterHeader, String rateLimitResetHeader,
			byte[] bodyBytes) {
	}

	public record TokenResponse(String accessToken, String refreshToken, String tokenType, String scopes,
			Instant accessTokenExpiresAt, Instant refreshTokenExpiresAt) {
		@Override
		public String toString() {
			return "TokenResponse[accessToken=[REDACTED], hasRefreshToken="
					+ (refreshToken != null && !refreshToken.isBlank()) + ", tokenType=" + tokenType
					+ ", accessTokenExpiresAt=" + accessTokenExpiresAt + "]";
		}
	}

	public static final class TokenExchangeException extends RuntimeException {

		private enum FailureKind {

			PERMANENT_REAUTH, PERMANENT_CLIENT_CONFIG, RATE_LIMITED, TRANSIENT

		}

		private final String errorCode;

		private final FailureKind kind;

		private final boolean clientConfigCode;

		private final long retryAfterSeconds;

		private TokenExchangeException(String errorCode, FailureKind kind, boolean clientConfigCode,
				long retryAfterSeconds, Throwable cause) {
			super("OAuth token exchange failed: " + errorCode, cause);
			this.errorCode = errorCode;
			this.kind = kind;
			this.clientConfigCode = clientConfigCode;
			this.retryAfterSeconds = retryAfterSeconds;
		}

		public static TokenExchangeException permanentReauth(String errorCode) {
			return new TokenExchangeException(errorCode, FailureKind.PERMANENT_REAUTH,
					PERMANENT_CLIENT_CONFIG_ERRORS.contains(errorCode), 0L, null);
		}

		public static TokenExchangeException permanentClientConfig(String errorCode) {
			return new TokenExchangeException(errorCode, FailureKind.PERMANENT_CLIENT_CONFIG, true, 0L, null);
		}

		public static TokenExchangeException rateLimited(long retryAfterSeconds) {
			return new TokenExchangeException("upstream_429", FailureKind.RATE_LIMITED, false,
					Math.max(1L, retryAfterSeconds), null);
		}

		public static TokenExchangeException transientFailure(String errorCode, Throwable cause) {
			return new TokenExchangeException(errorCode, FailureKind.TRANSIENT, false, 0L, cause);
		}

		public String errorCode() {
			return errorCode;
		}

		public boolean isPermanentReauthRequired() {
			return kind == FailureKind.PERMANENT_REAUTH;
		}

		public boolean isPermanentClientConfigError() {
			return kind == FailureKind.PERMANENT_CLIENT_CONFIG || clientConfigCode;
		}

		public boolean isRateLimited() {
			return kind == FailureKind.RATE_LIMITED;
		}

		public long retryAfterSeconds() {
			return retryAfterSeconds;
		}

	}

}
