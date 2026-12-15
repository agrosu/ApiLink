package org.arrowcast.apilink.config;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;
import org.springframework.validation.annotation.Validated;

/**
 * Strict, immutable declarative configuration model for ApiLink ({@code apilink.*}).
 * Unknown properties fail startup closed ({@code ignoreUnknownFields = false}).
 */
@Validated
@ConfigurationProperties(prefix = "apilink", ignoreUnknownFields = false)
public record ApiLinkProperties(
        @DefaultValue("1") Integer schemaVersion,
        @DefaultValue SecurityProperties security,
        @DefaultValue OAuthProperties oauth,
        @DefaultValue DefaultsProperties defaults,
        Map<String, ServiceConfig> services
) {

    public ApiLinkProperties {
        schemaVersion = schemaVersion == null ? 1 : schemaVersion;
        security = security == null ? new SecurityProperties(List.of(), List.of(), 65536, List.of()) : security;
        oauth = oauth == null ? new OAuthProperties(false, "", 300, 30, "v1", Map.of()) : oauth;
        defaults = defaults == null ? DefaultsProperties.standard() : defaults;
        services = services == null ? Map.of() : Collections.unmodifiableMap(new LinkedHashMap<>(services));
    }

    public record SecurityProperties(
            List<String> mcpBearerTokens,
            List<String> adminBearerTokens,
            @DefaultValue("65536") Integer mcpMaxRequestBytes,
            List<String> allowedMcpOrigins
    ) {

        public SecurityProperties {
            mcpBearerTokens = copyStringList(mcpBearerTokens);
            adminBearerTokens = copyStringList(adminBearerTokens);
            mcpMaxRequestBytes = mcpMaxRequestBytes == null ? 65536 : mcpMaxRequestBytes;
            allowedMcpOrigins = copyStringList(allowedMcpOrigins);
        }

        @Override
        public String toString() {
            return "SecurityProperties[mcpBearerTokensCount=" + mcpBearerTokens.size()
                    + ", adminBearerTokensCount=" + adminBearerTokens.size()
                    + ", mcpMaxRequestBytes=" + mcpMaxRequestBytes
                    + ", allowedMcpOrigins=" + allowedMcpOrigins + "]";
        }
    }

    public record OAuthProperties(
            @DefaultValue("false") Boolean enabled,
            @DefaultValue("") String publicBaseUrl,
            @DefaultValue("300") Integer stateTtlSeconds,
            @DefaultValue("30") Integer publicEndpointRequestsPerMinute,
            @DefaultValue("v1") String activeKeyId,
            Map<String, String> encryptionKeys
    ) {

        public OAuthProperties {
            enabled = enabled != null && enabled;
            publicBaseUrl = publicBaseUrl == null ? "" : publicBaseUrl;
            stateTtlSeconds = stateTtlSeconds == null ? 300 : stateTtlSeconds;
            publicEndpointRequestsPerMinute = publicEndpointRequestsPerMinute == null ? 30 : publicEndpointRequestsPerMinute;
            activeKeyId = activeKeyId == null ? "" : activeKeyId;
            encryptionKeys = copyStringMap(encryptionKeys);
        }

        public boolean isEnabled() {
            return Boolean.TRUE.equals(enabled);
        }

        @Override
        public String toString() {
            return "OAuthProperties[enabled=" + enabled
                    + ", publicBaseUrl=" + publicBaseUrl
                    + ", stateTtlSeconds=" + stateTtlSeconds
                    + ", publicEndpointRequestsPerMinute=" + publicEndpointRequestsPerMinute
                    + ", activeKeyId=" + activeKeyId
                    + ", encryptionKeyIds=" + encryptionKeys.keySet() + "]";
        }
    }

    public record DefaultsProperties(
            @DefaultValue("25") Integer maxToolsPerService,
            @DefaultValue("200") Integer maxDescriptionChars,
            @DefaultValue("3000") Integer connectTimeoutMs,
            @DefaultValue("15000") Integer readTimeoutMs,
            @DefaultValue("1048576") Integer maxResponseReadBytes,
            @DefaultValue("24576") Integer maxResponseReturnBytes,
            @DefaultValue RateLimitProperties rateLimit,
            @DefaultValue PiiRedactionProperties piiRedaction,
            @DefaultValue AuditProperties audit
    ) {

        public DefaultsProperties {
            maxToolsPerService = maxToolsPerService == null ? 25 : maxToolsPerService;
            maxDescriptionChars = maxDescriptionChars == null ? 200 : maxDescriptionChars;
            connectTimeoutMs = connectTimeoutMs == null ? 3000 : connectTimeoutMs;
            readTimeoutMs = readTimeoutMs == null ? 15000 : readTimeoutMs;
            maxResponseReadBytes = maxResponseReadBytes == null ? 1048576 : maxResponseReadBytes;
            maxResponseReturnBytes = maxResponseReturnBytes == null ? 24576 : maxResponseReturnBytes;
            rateLimit = rateLimit == null ? new RateLimitProperties(60, 5, 30) : rateLimit;
            piiRedaction = piiRedaction == null ? PiiRedactionProperties.standard() : piiRedaction;
            audit = audit == null ? new AuditProperties(false) : audit;
        }

        public static DefaultsProperties standard() {
            return new DefaultsProperties(
                    25,
                    200,
                    3000,
                    15000,
                    1048576,
                    24576,
                    new RateLimitProperties(60, 5, 30),
                    PiiRedactionProperties.standard(),
                    new AuditProperties(false)
            );
        }
    }

    public record RateLimitProperties(
            @DefaultValue("60") Integer perInstanceReadPerMinute,
            @DefaultValue("5") Integer perInstanceWritePerMinute,
            @DefaultValue("30") Integer perInstanceWritePerHour
    ) {

        public RateLimitProperties {
            perInstanceReadPerMinute = perInstanceReadPerMinute == null ? 60 : perInstanceReadPerMinute;
            perInstanceWritePerMinute = perInstanceWritePerMinute == null ? 5 : perInstanceWritePerMinute;
            perInstanceWritePerHour = perInstanceWritePerHour == null ? 30 : perInstanceWritePerHour;
        }
    }

    public record PiiRedactionProperties(
            @DefaultValue("true") Boolean enabled,
            @DefaultValue("[REDACTED]") String mask,
            List<String> fieldNames,
            List<String> excludeFieldNames,
            List<String> builtInPatterns,
            Map<String, String> customRe2jPatterns
    ) {

        private static final List<String> DEFAULT_FIELD_NAMES = List.of(
                "email", "phone", "ssn", "password", "secret", "token", "authorization"
        );
        public static final List<String> DEFAULT_EXCLUDE_FIELD_NAMES = List.of(
                "nextPageToken", "pageToken", "continuationToken", "cursorToken",
                "tokenCount", "maxTokens", "emailVerified", "phoneVerified", "phoneType",
                "authorizationsEnabled"
        );
        private static final List<String> DEFAULT_BUILT_IN_PATTERNS = List.of(
                "email", "phone", "jwt", "bearer"
        );

        public PiiRedactionProperties {
            enabled = enabled == null || enabled;
            mask = mask == null ? "[REDACTED]" : mask;
            fieldNames = fieldNames == null ? DEFAULT_FIELD_NAMES : copyStringList(fieldNames);
            excludeFieldNames = excludeFieldNames == null
                    ? DEFAULT_EXCLUDE_FIELD_NAMES
                    : copyStringList(excludeFieldNames);
            builtInPatterns = builtInPatterns == null ? DEFAULT_BUILT_IN_PATTERNS : copyStringList(builtInPatterns);
            customRe2jPatterns = copyStringMap(customRe2jPatterns);
        }

        public static PiiRedactionProperties standard() {
            return new PiiRedactionProperties(
                    true,
                    "[REDACTED]",
                    DEFAULT_FIELD_NAMES,
                    DEFAULT_EXCLUDE_FIELD_NAMES,
                    DEFAULT_BUILT_IN_PATTERNS,
                    Map.of()
            );
        }
    }

    public record AuditProperties(
            @DefaultValue("false") Boolean includePayloads
    ) {

        public AuditProperties {
            includePayloads = includePayloads != null && includePayloads;
        }
    }

    public record ServiceConfig(
            String specPath,
            String specSha256,
            String baseUrl,
            List<String> allowedHosts,
            Integer connectTimeoutMs,
            Integer readTimeoutMs,
            AuthConfig auth,
            ExposeConfig expose
    ) {

        public ServiceConfig {
            allowedHosts = copyStringList(allowedHosts);
        }

        public int effectiveConnectTimeoutMs(DefaultsProperties defaults) {
            return connectTimeoutMs != null ? connectTimeoutMs : defaults.connectTimeoutMs();
        }

        public int effectiveReadTimeoutMs(DefaultsProperties defaults) {
            return readTimeoutMs != null ? readTimeoutMs : defaults.readTimeoutMs();
        }
    }

    public record AuthConfig(
            String type,
            String authorizeUrl,
            String tokenUrl,
            String clientId,
            String clientSecret,
            String clientAuthMethod,
            List<String> scopes,
            String scopeDelimiter,
            Boolean pkceEnabled,
            Integer refreshSkewSeconds,
            Map<String, String> extraAuthorizeParams,
            Map<String, String> extraTokenParams,
            String headerName,
            String headerPrefix,
            String value
    ) {

        public static final String TYPE_OAUTH2_AUTHORIZATION_CODE = "oauth2-authorization-code";
        public static final String TYPE_STATIC_HEADER = "static-header";

        public AuthConfig {
            scopes = copyStringList(scopes);
            extraAuthorizeParams = copyStringMap(extraAuthorizeParams);
            extraTokenParams = copyStringMap(extraTokenParams);
        }

        public boolean isOAuth2AuthorizationCode() {
            return TYPE_OAUTH2_AUTHORIZATION_CODE.equals(type);
        }

        public boolean isStaticHeader() {
            return TYPE_STATIC_HEADER.equals(type);
        }

        public String effectiveClientAuthMethod() {
            return (clientAuthMethod == null || clientAuthMethod.isBlank())
                    ? "client_secret_basic"
                    : clientAuthMethod;
        }

        public String effectiveScopeDelimiter() {
            return (scopeDelimiter == null || scopeDelimiter.isEmpty()) ? " " : scopeDelimiter;
        }

        public boolean effectivePkceEnabled() {
            return pkceEnabled == null || pkceEnabled;
        }

        public int effectiveRefreshSkewSeconds() {
            return refreshSkewSeconds == null ? 60 : refreshSkewSeconds;
        }

        public String effectiveHeaderPrefix() {
            return headerPrefix == null ? "" : headerPrefix;
        }

        @Override
        public String toString() {
            return "AuthConfig[type=" + type
                    + ", authorizeUrl=" + authorizeUrl
                    + ", tokenUrl=" + tokenUrl
                    + ", clientId=" + clientId
                    + ", clientSecret=" + (clientSecret == null ? "null" : "[REDACTED]")
                    + ", clientAuthMethod=" + clientAuthMethod
                    + ", headerName=" + headerName
                    + ", value=" + (value == null ? "null" : "[REDACTED]") + "]";
        }
    }

    public record ExposeConfig(
            List<String> operationIds,
            List<String> readOverrides,
            List<String> enabledWriteTools
    ) {

        public ExposeConfig {
            operationIds = copyStringList(operationIds);
            readOverrides = copyStringList(readOverrides);
            enabledWriteTools = copyStringList(enabledWriteTools);
        }
    }

    private static List<String> copyStringList(List<String> input) {
        if (input == null || input.isEmpty()) {
            return List.of();
        }
        return Collections.unmodifiableList(new java.util.ArrayList<>(input));
    }

    private static Map<String, String> copyStringMap(Map<String, String> input) {
        if (input == null || input.isEmpty()) {
            return Map.of();
        }
        return Collections.unmodifiableMap(new LinkedHashMap<>(input));
    }
}
