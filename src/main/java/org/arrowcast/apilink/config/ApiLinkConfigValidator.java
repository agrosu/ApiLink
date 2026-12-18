package org.arrowcast.apilink.config;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Pattern;

import org.arrowcast.apilink.gateway.ResponseProjector;
import org.arrowcast.apilink.http.OutboundHeaderPolicy;
import org.arrowcast.apilink.http.SsrfIpValidator;
import org.springframework.beans.factory.InitializingBean;
import org.springframework.core.env.Environment;
import org.springframework.core.env.Profiles;
import org.springframework.stereotype.Component;

/**
 * Fail-closed startup validator enforcing ApiLink security, OAuth 2.0, response-budget,
 * and declarative service invariants before the gateway accepts traffic.
 */
@Component
public class ApiLinkConfigValidator implements InitializingBean {

    public static final int SUPPORTED_SCHEMA_VERSION = 1;
    public static final int MIN_BEARER_TOKEN_LENGTH = 32;
    public static final int MIN_RESPONSE_RETURN_BYTES = 16_384;
    public static final int MAX_RESPONSE_RETURN_BYTES = 32_768;
    public static final int AES_256_KEY_BYTES = 32;

    private static final Pattern SERVICE_ID_PATTERN = Pattern.compile("^[a-zA-Z0-9_-]{1,32}$");
    private static final Pattern SHA256_HEX_PATTERN = Pattern.compile("^[0-9a-fA-F]{64}$");
    private static final Pattern TOOL_ALIAS_PATTERN = Pattern.compile("^[a-zA-Z0-9_-]+$");
    public static final int MAX_TOOL_NAME_LENGTH = 64;

    private static final Set<String> VALID_CLIENT_AUTH_METHODS = Set.of(
            "client_secret_basic",
            "client_secret_post",
            "none"
    );
    private static final Set<String> VALID_CLIENT_CREDENTIALS_AUTH_METHODS = Set.of(
            "client_secret_basic",
            "client_secret_post"
    );
    private static final Set<String> VALID_BUILT_IN_PII_PATTERNS = Set.of(
            "email",
            "phone",
            "jwt",
            "bearer"
    );

    private final ApiLinkProperties properties;
    private final Environment environment;

    public ApiLinkConfigValidator(ApiLinkProperties properties, Environment environment) {
        this.properties = Objects.requireNonNull(properties, "properties must not be null");
        this.environment = Objects.requireNonNull(environment, "environment must not be null");
    }

    @Override
    public void afterPropertiesSet() {
        validate();
    }

    public void validate() {
        List<String> violations = new ArrayList<>();

        boolean localProfile = environment.acceptsProfiles(Profiles.of("local"));
        boolean prodProfile = environment.acceptsProfiles(Profiles.of("prod"));
        if (localProfile && prodProfile) {
            violations.add("Refusing to boot with both 'local' and 'prod' Spring profiles active simultaneously");
        }

        if (properties.schemaVersion() == null || properties.schemaVersion() != SUPPORTED_SCHEMA_VERSION) {
            violations.add("apilink.schema-version must be " + SUPPORTED_SCHEMA_VERSION);
        }

        validateSecurity(properties.security(), localProfile, violations);
        validateDefaults(properties.defaults(), violations);

        boolean oauthEnabled = properties.oauth().isEnabled();
        if (oauthEnabled) {
            validateOAuthSettings(properties.oauth(), localProfile, violations);
        }

        validateServices(properties.services(), properties.defaults(), oauthEnabled, localProfile, violations);

        if (!violations.isEmpty()) {
            throw new IllegalStateException(
                    "Invalid ApiLink configuration (fail-closed startup abort):\n - "
                            + String.join("\n - ", violations));
        }
    }

    private void validateSecurity(
            ApiLinkProperties.SecurityProperties security,
            boolean localProfile,
            List<String> violations
    ) {
        Set<String> mcpTokens = validateTokenList(
                "apilink.security.mcp-bearer-tokens",
                security.mcpBearerTokens(),
                localProfile,
                violations
        );
        Set<String> adminTokens = validateTokenList(
                "apilink.security.admin-bearer-tokens",
                security.adminBearerTokens(),
                localProfile,
                violations
        );

        for (String token : mcpTokens) {
            if (adminTokens.contains(token)) {
                violations.add("apilink.security.mcp-bearer-tokens and admin-bearer-tokens must be distinct");
                break;
            }
        }

        if (security.mcpMaxRequestBytes() == null || security.mcpMaxRequestBytes() <= 0) {
            violations.add("apilink.security.mcp-max-request-bytes must be > 0");
        }

        validateAllowedMcpOrigins(security.allowedMcpOrigins(), localProfile, violations);
    }

    private void validateAllowedMcpOrigins(
            List<String> origins,
            boolean localProfile,
            List<String> violations
    ) {
        if (origins == null || origins.isEmpty()) {
            return;
        }
        for (int i = 0; i < origins.size(); i++) {
            String prop = "apilink.security.allowed-mcp-origins[" + i + "]";
            String raw = origins.get(i);
            if (raw == null || raw.isBlank()) {
                violations.add(prop + " must not be blank");
                continue;
            }
            if (containsWhitespaceOrControl(raw)) {
                violations.add(prop + " must not contain whitespace or control characters");
                continue;
            }
            String trimmed = raw.trim();
            if ("*".equals(trimmed) || "null".equalsIgnoreCase(trimmed)) {
                violations.add(prop + " must be an exact scheme://host[:port] origin (wildcards and 'null' are forbidden)");
                continue;
            }
            if (trimmed.endsWith("/")) {
                violations.add(prop + " must not have a trailing slash or path");
                continue;
            }
            URI uri;
            try {
                uri = new URI(trimmed);
            } catch (URISyntaxException ex) {
                violations.add(prop + " is not a valid origin URI");
                continue;
            }
            String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
            boolean schemeAllowed = "https".equals(scheme) || (localProfile && "http".equals(scheme));
            if (!schemeAllowed) {
                violations.add(prop + " must use https scheme" + (localProfile ? " (or http under local profile)" : ""));
            }
            String host = uri.getHost();
            if (host == null || host.isBlank()) {
                violations.add(prop + " must include a valid host");
                continue;
            }
            if (uri.getUserInfo() != null) {
                violations.add(prop + " must not embed userinfo");
            }
            if (uri.getRawPath() != null && !uri.getRawPath().isEmpty()) {
                violations.add(prop + " must not contain a path");
            }
            if (uri.getRawQuery() != null || uri.getRawFragment() != null) {
                violations.add(prop + " must not contain query parameters or fragments");
            }
        }
    }

    private Set<String> validateTokenList(
            String propertyName,
            List<String> tokens,
            boolean localProfile,
            List<String> violations
    ) {
        Set<String> seen = new HashSet<>();
        if (tokens == null || tokens.isEmpty()) {
            violations.add(propertyName + " must contain at least one non-blank token");
            return seen;
        }
        for (int i = 0; i < tokens.size(); i++) {
            String token = tokens.get(i);
            if (token == null || token.isBlank()) {
                violations.add(propertyName + "[" + i + "] must not be blank");
                continue;
            }
            if (containsWhitespaceOrControl(token)) {
                violations.add(propertyName + "[" + i + "] must not contain whitespace or control characters");
                continue;
            }
            if (!localProfile && token.length() < MIN_BEARER_TOKEN_LENGTH) {
                violations.add(propertyName + "[" + i + "] must be at least "
                        + MIN_BEARER_TOKEN_LENGTH + " characters outside local profile");
            }
            seen.add(token);
        }
        return seen;
    }

    private void validateDefaults(ApiLinkProperties.DefaultsProperties defaults, List<String> violations) {
        if (defaults.maxToolsPerService() <= 0) {
            violations.add("apilink.defaults.max-tools-per-service must be > 0");
        }
        if (defaults.maxDescriptionChars() <= 0) {
            violations.add("apilink.defaults.max-description-chars must be > 0");
        }
        if (defaults.connectTimeoutMs() <= 0) {
            violations.add("apilink.defaults.connect-timeout-ms must be > 0");
        }
        if (defaults.readTimeoutMs() <= 0) {
            violations.add("apilink.defaults.read-timeout-ms must be > 0");
        }
        if (defaults.maxResponseReadBytes() <= 0) {
            violations.add("apilink.defaults.max-response-read-bytes must be > 0");
        }
        int returnBytes = defaults.maxResponseReturnBytes();
        if (returnBytes < MIN_RESPONSE_RETURN_BYTES || returnBytes > MAX_RESPONSE_RETURN_BYTES) {
            violations.add("apilink.defaults.max-response-return-bytes must be within ["
                    + MIN_RESPONSE_RETURN_BYTES + ", " + MAX_RESPONSE_RETURN_BYTES + "]");
        }
        if (defaults.maxResponseReadBytes() > 0 && returnBytes > defaults.maxResponseReadBytes()) {
            violations.add("apilink.defaults.max-response-return-bytes must be <= max-response-read-bytes");
        }

        ApiLinkProperties.RateLimitProperties rateLimit = defaults.rateLimit();
        if (rateLimit.perInstanceReadPerMinute() <= 0) {
            violations.add("apilink.defaults.rate-limit.per-instance-read-per-minute must be > 0");
        }
        if (rateLimit.perInstanceWritePerMinute() <= 0) {
            violations.add("apilink.defaults.rate-limit.per-instance-write-per-minute must be > 0");
        }
        if (rateLimit.perInstanceWritePerHour() <= 0) {
            violations.add("apilink.defaults.rate-limit.per-instance-write-per-hour must be > 0");
        }
        if (rateLimit.perInstanceWritePerHour() < rateLimit.perInstanceWritePerMinute()) {
            violations.add("apilink.defaults.rate-limit.per-instance-write-per-hour must be >= per-instance-write-per-minute");
        }

        ApiLinkProperties.PiiRedactionProperties pii = defaults.piiRedaction();
        if (Boolean.TRUE.equals(pii.enabled()) && (pii.mask() == null || pii.mask().isBlank())) {
            violations.add("apilink.defaults.pii-redaction.mask must not be blank when redaction is enabled");
        }
        for (int i = 0; i < pii.fieldNames().size(); i++) {
            String fieldName = pii.fieldNames().get(i);
            if (fieldName == null || fieldName.isBlank()) {
                violations.add("apilink.defaults.pii-redaction.field-names[" + i + "] must not be blank");
            }
        }
        for (int i = 0; i < pii.excludeFieldNames().size(); i++) {
            String excluded = pii.excludeFieldNames().get(i);
            if (excluded == null || excluded.isBlank()) {
                violations.add("apilink.defaults.pii-redaction.exclude-field-names[" + i + "] must not be blank");
            }
        }
        for (String builtIn : pii.builtInPatterns()) {
            if (builtIn == null || !VALID_BUILT_IN_PII_PATTERNS.contains(builtIn.toLowerCase(Locale.ROOT))) {
                violations.add("apilink.defaults.pii-redaction.built-in-patterns contains unsupported entry: " + builtIn);
            }
        }
        for (Map.Entry<String, String> entry : pii.customRe2jPatterns().entrySet()) {
            String name = entry.getKey();
            String regex = entry.getValue();
            if (name == null || name.isBlank()) {
                violations.add("apilink.defaults.pii-redaction.custom-re2j-patterns contains a blank pattern name");
                continue;
            }
            if (regex == null || regex.isBlank()) {
                violations.add("apilink.defaults.pii-redaction.custom-re2j-patterns." + name + " must not be blank");
                continue;
            }
            try {
                com.google.re2j.Pattern.compile(regex);
            } catch (RuntimeException ex) {
                violations.add("apilink.defaults.pii-redaction.custom-re2j-patterns." + name
                        + " is not a valid RE2J pattern: " + ex.getMessage());
            }
        }
    }

    private void validateOAuthSettings(
            ApiLinkProperties.OAuthProperties oauth,
            boolean localProfile,
            List<String> violations
    ) {
        validateAbsoluteUrl(
                "apilink.oauth.public-base-url",
                oauth.publicBaseUrl(),
                localProfile,
                null,
                true,
                violations
        );

        if (oauth.stateTtlSeconds() <= 0) {
            violations.add("apilink.oauth.state-ttl-seconds must be > 0");
        }
        if (oauth.publicEndpointRequestsPerMinute() <= 0) {
            violations.add("apilink.oauth.public-endpoint-requests-per-minute must be > 0");
        }

        String activeKeyId = oauth.activeKeyId();
        Map<String, String> keys = oauth.encryptionKeys();
        if (activeKeyId == null || activeKeyId.isBlank()) {
            violations.add("apilink.oauth.active-key-id must not be blank when apilink.oauth.enabled=true");
        }
        if (keys == null || keys.isEmpty()) {
            violations.add("apilink.oauth.encryption-keys must contain at least one 32-byte Base64 AES key when apilink.oauth.enabled=true");
            return;
        }
        if (activeKeyId != null && !activeKeyId.isBlank() && !keys.containsKey(activeKeyId)) {
            violations.add("apilink.oauth.active-key-id '" + activeKeyId + "' is not present in apilink.oauth.encryption-keys");
        }
        for (Map.Entry<String, String> entry : keys.entrySet()) {
            String keyId = entry.getKey();
            String encoded = entry.getValue();
            if (keyId == null || keyId.isBlank()) {
                violations.add("apilink.oauth.encryption-keys contains a blank key id");
                continue;
            }
            if (encoded == null || encoded.isBlank()) {
                violations.add("apilink.oauth.encryption-keys." + keyId + " must not be blank");
                continue;
            }
            try {
                byte[] decoded = Base64.getDecoder().decode(encoded.trim());
                if (decoded.length != AES_256_KEY_BYTES) {
                    violations.add("apilink.oauth.encryption-keys." + keyId + " must decode to exactly "
                            + AES_256_KEY_BYTES + " bytes (got " + decoded.length + ")");
                }
            } catch (IllegalArgumentException ex) {
                violations.add("apilink.oauth.encryption-keys." + keyId + " is not valid Base64");
            }
        }
    }

    private void validateServices(
            Map<String, ApiLinkProperties.ServiceConfig> services,
            ApiLinkProperties.DefaultsProperties defaults,
            boolean oauthEnabled,
            boolean localProfile,
            List<String> violations
    ) {
        for (Map.Entry<String, ApiLinkProperties.ServiceConfig> entry : services.entrySet()) {
            String serviceId = entry.getKey();
            ApiLinkProperties.ServiceConfig service = entry.getValue();
            String prefix = "apilink.services." + serviceId;

            if (serviceId == null || !SERVICE_ID_PATTERN.matcher(serviceId).matches() || serviceId.contains("__")) {
                violations.add(prefix + " serviceId must match [a-zA-Z0-9_-]{1,32} and must not contain '__'");
            }
            if (service == null) {
                violations.add(prefix + " must not be null");
                continue;
            }

            validateSpec(prefix, service, violations);
            Set<String> normalizedAllowedHosts = validateAllowedHosts(prefix, service.allowedHosts(), localProfile, violations);
            validateAbsoluteUrl(prefix + ".base-url", service.baseUrl(), localProfile, normalizedAllowedHosts, true, violations);

            if (service.connectTimeoutMs() != null && service.connectTimeoutMs() <= 0) {
                violations.add(prefix + ".connect-timeout-ms must be > 0");
            }
            if (service.readTimeoutMs() != null && service.readTimeoutMs() <= 0) {
                violations.add(prefix + ".read-timeout-ms must be > 0");
            }

            validateAuth(prefix, service.auth(), oauthEnabled, localProfile, normalizedAllowedHosts, violations);
            validateDefaultHeaders(prefix, service.defaultHeaders(), service.auth(), violations);
            validateServiceOverrides(prefix, service, defaults, violations);
            validateExpose(prefix, serviceId, service.expose(), violations);
        }
    }

    private void validateSpec(
            String prefix,
            ApiLinkProperties.ServiceConfig service,
            List<String> violations
    ) {
        String specPath = service.specPath();
        if (specPath == null || specPath.isBlank()) {
            violations.add(prefix + ".spec-path must not be blank");
        } else {
            String lower = specPath.trim().toLowerCase(Locale.ROOT);
            if (!lower.startsWith("classpath:") && !lower.startsWith("file:")) {
                violations.add(prefix + ".spec-path must use classpath: or file: scheme (remote specs are forbidden)");
            }
        }

        String sha256 = service.specSha256();
        if (sha256 == null || !SHA256_HEX_PATTERN.matcher(sha256.trim()).matches()) {
            violations.add(prefix + ".spec-sha256 must be a 64-character hexadecimal SHA-256 digest");
        }
    }

    private Set<String> validateAllowedHosts(
            String prefix,
            List<String> allowedHosts,
            boolean localProfile,
            List<String> violations
    ) {
        Set<String> normalized = new HashSet<>();
        if (allowedHosts == null || allowedHosts.isEmpty()) {
            violations.add(prefix + ".allowed-hosts must contain at least one hostname");
            return normalized;
        }
        for (int i = 0; i < allowedHosts.size(); i++) {
            String rawHost = allowedHosts.get(i);
            if (rawHost == null || rawHost.isBlank()) {
                violations.add(prefix + ".allowed-hosts[" + i + "] must not be blank");
                continue;
            }
            String host = SsrfIpValidator.normalizeHostForMatch(rawHost);
            if (host.contains("*") || host.contains("/") || host.contains("://") || host.contains(" ")) {
                violations.add(prefix + ".allowed-hosts[" + i + "] must be an exact hostname without scheme, path, or wildcards");
                continue;
            }
            if (!localProfile && isRawIpLiteral(host)) {
                violations.add(prefix + ".allowed-hosts[" + i + "] must not be a raw IP literal outside local profile");
                continue;
            }
            normalized.add(host);
        }
        return normalized;
    }

    private void validateAuth(
            String prefix,
            ApiLinkProperties.AuthConfig auth,
            boolean oauthEnabled,
            boolean localProfile,
            Set<String> allowedHosts,
            List<String> violations
    ) {
        if (auth == null || auth.type() == null || auth.type().isBlank()) {
            violations.add(prefix + ".auth.type must be 'oauth2-authorization-code', 'oauth2-client-credentials', or 'static-header'");
            return;
        }

        if (auth.isOAuth2AuthorizationCode()) {
            if (!oauthEnabled) {
                violations.add(prefix + ".auth.type is 'oauth2-authorization-code' but apilink.oauth.enabled is false");
            }
            validateAbsoluteUrl(prefix + ".auth.authorize-url", auth.authorizeUrl(), localProfile, allowedHosts, false, violations);
            validateAbsoluteUrl(prefix + ".auth.token-url", auth.tokenUrl(), localProfile, allowedHosts, false, violations);
            if (auth.clientId() == null || auth.clientId().isBlank()) {
                violations.add(prefix + ".auth.client-id must not be blank");
            }
            String method = auth.effectiveClientAuthMethod();
            if (!VALID_CLIENT_AUTH_METHODS.contains(method)) {
                violations.add(prefix + ".auth.client-auth-method must be one of " + VALID_CLIENT_AUTH_METHODS);
            } else if (!"none".equals(method) && (auth.clientSecret() == null || auth.clientSecret().isBlank())) {
                violations.add(prefix + ".auth.client-secret must not be blank when client-auth-method is " + method);
            }
            if (auth.effectiveRefreshSkewSeconds() < 0) {
                violations.add(prefix + ".auth.refresh-skew-seconds must be >= 0");
            }
            int keepAliveHours = auth.effectiveKeepAliveIntervalHours();
            if (keepAliveHours < ApiLinkProperties.AuthConfig.MIN_KEEP_ALIVE_INTERVAL_HOURS
                    || keepAliveHours > ApiLinkProperties.AuthConfig.MAX_KEEP_ALIVE_INTERVAL_HOURS) {
                violations.add(prefix + ".auth.keep-alive-interval-hours must be between "
                        + ApiLinkProperties.AuthConfig.MIN_KEEP_ALIVE_INTERVAL_HOURS + " and "
                        + ApiLinkProperties.AuthConfig.MAX_KEEP_ALIVE_INTERVAL_HOURS);
            }
            if (isNonBlank(auth.headerName()) || isNonBlank(auth.value())) {
                violations.add(prefix + ".auth must not mix static-header fields with oauth2-authorization-code");
            }
        } else if (auth.isOAuth2ClientCredentials()) {
            validateAbsoluteUrl(prefix + ".auth.token-url", auth.tokenUrl(), localProfile, allowedHosts, false, violations);
            if (auth.clientId() == null || auth.clientId().isBlank()) {
                violations.add(prefix + ".auth.client-id must not be blank");
            }
            String method = auth.effectiveClientAuthMethod();
            if (!VALID_CLIENT_CREDENTIALS_AUTH_METHODS.contains(method)) {
                violations.add(prefix + ".auth.client-auth-method must be one of "
                        + VALID_CLIENT_CREDENTIALS_AUTH_METHODS + " for oauth2-client-credentials");
            } else if (auth.clientSecret() == null || auth.clientSecret().isBlank()) {
                violations.add(prefix + ".auth.client-secret must not be blank for oauth2-client-credentials");
            }
            if (auth.effectiveRefreshSkewSeconds() < 0) {
                violations.add(prefix + ".auth.refresh-skew-seconds must be >= 0");
            }
            if (isNonBlank(auth.authorizeUrl())
                    || auth.pkceEnabled() != null
                    || !auth.extraAuthorizeParams().isEmpty()
                    || isNonBlank(auth.headerName())
                    || isNonBlank(auth.headerPrefix())
                    || isNonBlank(auth.value())) {
                violations.add(prefix
                        + ".auth must not mix authorization-code or static-header fields with oauth2-client-credentials");
            }
        } else if (auth.isStaticHeader()) {
            if (!OutboundHeaderPolicy.isValidHeaderName(auth.headerName())) {
                violations.add(prefix + ".auth.header-name must be a valid non-blank HTTP header name");
            }
            if (auth.value() == null || auth.value().isBlank() || containsCrLf(auth.value())) {
                violations.add(prefix + ".auth.value must be non-blank and must not contain CR/LF characters");
            }
            if (auth.headerPrefix() != null && containsCrLf(auth.headerPrefix())) {
                violations.add(prefix + ".auth.header-prefix must not contain CR/LF characters");
            }
            if (isNonBlank(auth.authorizeUrl()) || isNonBlank(auth.tokenUrl())) {
                violations.add(prefix + ".auth must not mix OAuth URLs with static-header");
            }
        } else {
            violations.add(prefix + ".auth.type '" + auth.type()
                    + "' is unsupported (expected 'oauth2-authorization-code', 'oauth2-client-credentials', or 'static-header')");
        }
    }

    private void validateDefaultHeaders(
            String prefix,
            Map<String, String> defaultHeaders,
            ApiLinkProperties.AuthConfig auth,
            List<String> violations
    ) {
        if (defaultHeaders == null || defaultHeaders.isEmpty()) {
            return;
        }
        String staticAuthHeaderLower = (auth != null && auth.isStaticHeader() && auth.headerName() != null)
                ? auth.headerName().toLowerCase(Locale.ROOT)
                : "";
        Set<String> seenLowerNames = new HashSet<>();
        for (Map.Entry<String, String> entry : defaultHeaders.entrySet()) {
            String name = entry.getKey();
            String value = entry.getValue();
            if (!OutboundHeaderPolicy.isValidHeaderName(name)) {
                violations.add(prefix + ".default-headers contains invalid HTTP header name: " + name);
                continue;
            }
            String lower = name.toLowerCase(Locale.ROOT);
            if (!seenLowerNames.add(lower)) {
                violations.add(prefix + ".default-headers contains case-insensitive duplicate header: " + name);
            }
            if (OutboundHeaderPolicy.isForbiddenHeaderName(name) || lower.equals(staticAuthHeaderLower)) {
                violations.add(prefix + ".default-headers." + name + " is a forbidden or auth-colliding header");
            }
            if (value == null || OutboundHeaderPolicy.containsIllegalHeaderValueChar(value)) {
                violations.add(prefix + ".default-headers." + name + " must not be null or contain illegal control characters");
            }
        }
    }

    private void validateServiceOverrides(
            String prefix,
            ApiLinkProperties.ServiceConfig service,
            ApiLinkProperties.DefaultsProperties defaults,
            List<String> violations
    ) {
        if (service.maxResponseReturnBytes() != null) {
            int returnBytes = service.maxResponseReturnBytes();
            if (returnBytes < MIN_RESPONSE_RETURN_BYTES || returnBytes > MAX_RESPONSE_RETURN_BYTES) {
                violations.add(prefix + ".max-response-return-bytes must be within ["
                        + MIN_RESPONSE_RETURN_BYTES + ", " + MAX_RESPONSE_RETURN_BYTES + "]");
            }
            if (defaults.maxResponseReadBytes() > 0 && returnBytes > defaults.maxResponseReadBytes()) {
                violations.add(prefix + ".max-response-return-bytes must be <= apilink.defaults.max-response-read-bytes");
            }
        }

        ApiLinkProperties.ServiceRateLimitOverride rl = service.rateLimit();
        if (rl != null) {
            if (rl.perInstanceReadPerMinute() != null && rl.perInstanceReadPerMinute() <= 0) {
                violations.add(prefix + ".rate-limit.per-instance-read-per-minute must be > 0");
            }
            if (rl.perInstanceWritePerMinute() != null && rl.perInstanceWritePerMinute() <= 0) {
                violations.add(prefix + ".rate-limit.per-instance-write-per-minute must be > 0");
            }
            if (rl.perInstanceWritePerHour() != null && rl.perInstanceWritePerHour() <= 0) {
                violations.add(prefix + ".rate-limit.per-instance-write-per-hour must be > 0");
            }
            ApiLinkProperties.RateLimitProperties effective = service.effectiveRateLimit(defaults);
            if (effective.perInstanceWritePerMinute() > 0
                    && effective.perInstanceWritePerHour() > 0
                    && effective.perInstanceWritePerHour() < effective.perInstanceWritePerMinute()) {
                violations.add(prefix + ".rate-limit effective per-instance-write-per-hour ("
                        + effective.perInstanceWritePerHour() + ") must be >= effective per-instance-write-per-minute ("
                        + effective.perInstanceWritePerMinute() + ")");
            }
        }

        ApiLinkProperties.ServicePiiRedactionOverride pii = service.piiRedaction();
        if (pii != null) {
            for (int i = 0; i < pii.extraFieldNames().size(); i++) {
                String fieldName = pii.extraFieldNames().get(i);
                if (fieldName == null || fieldName.isBlank()) {
                    violations.add(prefix + ".pii-redaction.extra-field-names[" + i + "] must not be blank");
                }
            }
            for (Map.Entry<String, String> entry : pii.extraCustomRe2jPatterns().entrySet()) {
                String name = entry.getKey();
                String regex = entry.getValue();
                if (name == null || name.isBlank()) {
                    violations.add(prefix + ".pii-redaction.extra-custom-re2j-patterns contains a blank pattern name");
                    continue;
                }
                if (regex == null || regex.isBlank()) {
                    violations.add(prefix + ".pii-redaction.extra-custom-re2j-patterns." + name + " must not be blank");
                    continue;
                }
                try {
                    com.google.re2j.Pattern.compile(regex);
                } catch (RuntimeException ex) {
                    violations.add(prefix + ".pii-redaction.extra-custom-re2j-patterns." + name
                            + " is not a valid RE2J pattern: " + ex.getMessage());
                }
            }
        }
    }

    private void validateExpose(
            String prefix,
            String serviceId,
            ApiLinkProperties.ExposeConfig expose,
            List<String> violations
    ) {
        if (expose == null || expose.operationIds().isEmpty()) {
            violations.add(prefix + ".expose.operation-ids must contain at least one operation selector");
            return;
        }
        for (int i = 0; i < expose.operationIds().size(); i++) {
            String op = expose.operationIds().get(i);
            if (op == null || op.isBlank()) {
                violations.add(prefix + ".expose.operation-ids[" + i + "] must not be blank");
            }
        }

        Set<String> seenSelectors = new HashSet<>();
        Set<String> seenAliases = new HashSet<>();
        for (int i = 0; i < expose.toolNameAliases().size(); i++) {
            ApiLinkProperties.ToolNameAlias entry = expose.toolNameAliases().get(i);
            String aliasPrefix = prefix + ".expose.tool-name-aliases[" + i + "]";
            if (entry == null) {
                violations.add(aliasPrefix + " must not be null");
                continue;
            }
            String selector = entry.selector();
            String alias = entry.alias();
            if (selector == null || selector.isBlank()) {
                violations.add(aliasPrefix + ".selector must not be blank");
            } else if (!seenSelectors.add(selector.trim())) {
                violations.add(aliasPrefix + ".selector '" + selector.trim() + "' is duplicated");
            }
            if (alias == null || alias.isBlank()) {
                violations.add(aliasPrefix + ".alias must not be blank");
            } else {
                String trimmedAlias = alias.trim();
                if (!TOOL_ALIAS_PATTERN.matcher(trimmedAlias).matches() || trimmedAlias.contains("__")) {
                    violations.add(aliasPrefix + ".alias '" + trimmedAlias
                            + "' must match [a-zA-Z0-9_-]+ and must not contain '__'");
                } else if (serviceId != null && (serviceId.length() + 2 + trimmedAlias.length()) > MAX_TOOL_NAME_LENGTH) {
                    violations.add(aliasPrefix + ".alias '" + trimmedAlias + "' produces tool name '"
                            + serviceId + "__" + trimmedAlias + "' exceeding " + MAX_TOOL_NAME_LENGTH + " chars");
                }
                if (!seenAliases.add(trimmedAlias)) {
                    violations.add(aliasPrefix + ".alias '" + trimmedAlias + "' is duplicated");
                }
            }
        }

        for (Map.Entry<String, ApiLinkProperties.ResponseProjectionConfig> entry : expose.responseProjections().entrySet()) {
            String toolName = entry.getKey();
            ApiLinkProperties.ResponseProjectionConfig proj = entry.getValue();
            String projPrefix = prefix + ".expose.response-projections." + toolName;
            if (toolName == null || toolName.isBlank()) {
                violations.add(prefix + ".expose.response-projections contains a blank tool name key");
                continue;
            }
            if (proj == null) {
                violations.add(projPrefix + " must not be null");
                continue;
            }
            boolean hasInclude = !proj.includeFields().isEmpty();
            boolean hasExclude = !proj.excludeFields().isEmpty();
            if (hasInclude && hasExclude) {
                violations.add(projPrefix + " must not specify both include-fields and exclude-fields");
                continue;
            }
            if (!hasInclude && !hasExclude) {
                violations.add(projPrefix + " must specify either non-empty include-fields or exclude-fields");
                continue;
            }
            String listName = hasInclude ? "include-fields" : "exclude-fields";
            List<String> paths = hasInclude ? proj.includeFields() : proj.excludeFields();
            if (paths.size() > ResponseProjector.MAX_PATHS_PER_TOOL) {
                violations.add(projPrefix + "." + listName + " exceeds maximum of "
                        + ResponseProjector.MAX_PATHS_PER_TOOL + " paths");
            }
            for (int i = 0; i < paths.size(); i++) {
                String pathError = ResponseProjector.validatePathError(paths.get(i));
                if (pathError != null) {
                    violations.add(projPrefix + "." + listName + "[" + i + "] " + pathError);
                }
            }
        }
    }

    private void validateAbsoluteUrl(
            String propertyName,
            String rawUrl,
            boolean localProfile,
            Set<String> allowedHosts,
            boolean forbidQueryOrFragment,
            List<String> violations
    ) {
        if (rawUrl == null || rawUrl.isBlank()) {
            violations.add(propertyName + " must not be blank");
            return;
        }
        URI uri;
        try {
            uri = new URI(rawUrl.trim());
        } catch (URISyntaxException ex) {
            violations.add(propertyName + " is not a valid URI");
            return;
        }

        String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
        boolean schemeAllowed = "https".equals(scheme) || (localProfile && "http".equals(scheme));
        if (!schemeAllowed) {
            violations.add(propertyName + " must use https scheme" + (localProfile ? " (or http under local profile)" : ""));
        }

        String host = uri.getHost();
        if (host == null || host.isBlank()) {
            violations.add(propertyName + " must include a valid host");
            return;
        }

        if (uri.getUserInfo() != null) {
            violations.add(propertyName + " must not embed userinfo credentials");
        }
        if (forbidQueryOrFragment && (uri.getQuery() != null || uri.getFragment() != null)) {
            violations.add(propertyName + " must not contain query parameters or fragments");
        }

        String normalizedHost = SsrfIpValidator.normalizeHostForMatch(host);
        if (!localProfile && isRawIpLiteral(normalizedHost)) {
            violations.add(propertyName + " must not use a raw IP literal outside local profile");
        }
        if (allowedHosts != null && !allowedHosts.isEmpty() && !allowedHosts.contains(normalizedHost)) {
            violations.add(propertyName + " host '" + normalizedHost + "' must be listed in allowed-hosts");
        }
    }

    static boolean isRawIpLiteral(String host) {
        return SsrfIpValidator.isRawIpLiteral(host);
    }

    private static boolean containsWhitespaceOrControl(String value) {
        for (int i = 0; i < value.length(); i++) {
            char ch = value.charAt(i);
            if (Character.isWhitespace(ch) || ch <= 0x1F || ch == 0x7F) {
                return true;
            }
        }
        return false;
    }

    private static boolean containsCrLf(String value) {
        return value.indexOf('\r') >= 0 || value.indexOf('\n') >= 0;
    }

    private static boolean isNonBlank(String value) {
        return value != null && !value.isBlank();
    }
}
