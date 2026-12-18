package org.arrowcast.apilink.config;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.ConstructorBinding;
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
        @DefaultValue("false") Boolean validateOnly,
        @DefaultValue SecurityProperties security,
        @DefaultValue OAuthProperties oauth,
        @DefaultValue DefaultsProperties defaults,
        Map<String, ServiceConfig> services
) {

    @ConstructorBinding
    public ApiLinkProperties {
        schemaVersion = schemaVersion == null ? 1 : schemaVersion;
        validateOnly = Boolean.TRUE.equals(validateOnly);
        security = security == null ? new SecurityProperties(List.of(), List.of(), 65536, List.of()) : security;
        oauth = oauth == null ? new OAuthProperties(false, "", 300, 30, "v1", Map.of()) : oauth;
        defaults = defaults == null ? DefaultsProperties.standard() : defaults;
        services = services == null ? Map.of() : Collections.unmodifiableMap(new LinkedHashMap<>(services));
    }

    public ApiLinkProperties(
            Integer schemaVersion,
            SecurityProperties security,
            OAuthProperties oauth,
            DefaultsProperties defaults,
            Map<String, ServiceConfig> services
    ) {
        this(schemaVersion, false, security, oauth, defaults, services);
    }

    public boolean isValidateOnly() {
        return Boolean.TRUE.equals(validateOnly);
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
            Map<String, String> encryptionKeys,
            @DefaultValue BackgroundRefreshProperties backgroundRefresh
    ) {

        public OAuthProperties(
                Boolean enabled,
                String publicBaseUrl,
                Integer stateTtlSeconds,
                Integer publicEndpointRequestsPerMinute,
                String activeKeyId,
                Map<String, String> encryptionKeys
        ) {
            this(enabled, publicBaseUrl, stateTtlSeconds, publicEndpointRequestsPerMinute,
                    activeKeyId, encryptionKeys, null);
        }

        @ConstructorBinding
        public OAuthProperties {
            backgroundRefresh = backgroundRefresh == null ? new BackgroundRefreshProperties(true) : backgroundRefresh;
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

    /** Global switch for the in-process OAuth background token refresher (default on). */
    public record BackgroundRefreshProperties(
            @DefaultValue("true") Boolean enabled
    ) {

        public BackgroundRefreshProperties {
            enabled = enabled == null || enabled;
        }

        public boolean isEnabled() {
            return Boolean.TRUE.equals(enabled);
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
                "next_token", "previous_token", "pagination_token",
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
            ExposeConfig expose,
            Map<String, String> defaultHeaders,
            Integer maxResponseReturnBytes,
            ServiceRateLimitOverride rateLimit,
            ServicePiiRedactionOverride piiRedaction
    ) {

        @ConstructorBinding
        public ServiceConfig {
            allowedHosts = copyStringList(allowedHosts);
            defaultHeaders = copyStringMap(defaultHeaders);
        }

        public ServiceConfig(
                String specPath,
                String specSha256,
                String baseUrl,
                List<String> allowedHosts,
                Integer connectTimeoutMs,
                Integer readTimeoutMs,
                AuthConfig auth,
                ExposeConfig expose
        ) {
            this(specPath, specSha256, baseUrl, allowedHosts, connectTimeoutMs, readTimeoutMs,
                    auth, expose, Map.of(), null, null, null);
        }

        public int effectiveConnectTimeoutMs(DefaultsProperties defaults) {
            return connectTimeoutMs != null ? connectTimeoutMs : defaults.connectTimeoutMs();
        }

        public int effectiveReadTimeoutMs(DefaultsProperties defaults) {
            return readTimeoutMs != null ? readTimeoutMs : defaults.readTimeoutMs();
        }

        public int effectiveMaxResponseReturnBytes(DefaultsProperties defaults) {
            return maxResponseReturnBytes != null ? maxResponseReturnBytes : defaults.maxResponseReturnBytes();
        }

        public RateLimitProperties effectiveRateLimit(DefaultsProperties defaults) {
            RateLimitProperties base = defaults.rateLimit();
            if (rateLimit == null) {
                return base;
            }
            return new RateLimitProperties(
                    rateLimit.perInstanceReadPerMinute() != null
                            ? rateLimit.perInstanceReadPerMinute()
                            : base.perInstanceReadPerMinute(),
                    rateLimit.perInstanceWritePerMinute() != null
                            ? rateLimit.perInstanceWritePerMinute()
                            : base.perInstanceWritePerMinute(),
                    rateLimit.perInstanceWritePerHour() != null
                            ? rateLimit.perInstanceWritePerHour()
                            : base.perInstanceWritePerHour()
            );
        }

        public int extraPiiFieldNamesCount() {
            return piiRedaction == null ? 0 : piiRedaction.extraFieldNames().size();
        }

        public int extraPiiCustomPatternsCount() {
            return piiRedaction == null ? 0 : piiRedaction.extraCustomRe2jPatterns().size();
        }

        @Override
        public String toString() {
            return "ServiceConfig[baseUrl=" + baseUrl
                    + ", allowedHosts=" + allowedHosts
                    + ", connectTimeoutMs=" + connectTimeoutMs
                    + ", readTimeoutMs=" + readTimeoutMs
                    + ", maxResponseReturnBytes=" + maxResponseReturnBytes
                    + ", defaultHeaderNames=" + defaultHeaders.keySet()
                    + ", rateLimit=" + rateLimit
                    + ", piiRedaction=" + piiRedaction
                    + ", auth=" + auth
                    + ", expose=" + expose + "]";
        }
    }

    public record ServiceRateLimitOverride(
            Integer perInstanceReadPerMinute,
            Integer perInstanceWritePerMinute,
            Integer perInstanceWritePerHour
    ) {
    }

    public record ServicePiiRedactionOverride(
            List<String> extraFieldNames,
            Map<String, String> extraCustomRe2jPatterns
    ) {

        public ServicePiiRedactionOverride {
            extraFieldNames = copyStringList(extraFieldNames);
            extraCustomRe2jPatterns = copyStringMap(extraCustomRe2jPatterns);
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
            String value,
            Boolean backgroundRefreshEnabled,
            Integer keepAliveIntervalHours
    ) {

        public static final int DEFAULT_KEEP_ALIVE_INTERVAL_HOURS = 12;
        public static final int MIN_KEEP_ALIVE_INTERVAL_HOURS = 1;
        public static final int MAX_KEEP_ALIVE_INTERVAL_HOURS = 720;
        public static final String TYPE_OAUTH2_AUTHORIZATION_CODE = "oauth2-authorization-code";
        public static final String TYPE_OAUTH2_CLIENT_CREDENTIALS = "oauth2-client-credentials";
        public static final String TYPE_STATIC_HEADER = "static-header";

        public AuthConfig(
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
            this(type, authorizeUrl, tokenUrl, clientId, clientSecret, clientAuthMethod, scopes,
                    scopeDelimiter, pkceEnabled, refreshSkewSeconds, extraAuthorizeParams,
                    extraTokenParams, headerName, headerPrefix, value, null, null);
        }

        @ConstructorBinding
        public AuthConfig {
            scopes = copyStringList(scopes);
            extraAuthorizeParams = copyStringMap(extraAuthorizeParams);
            extraTokenParams = copyStringMap(extraTokenParams);
        }

        public boolean isOAuth2AuthorizationCode() {
            return TYPE_OAUTH2_AUTHORIZATION_CODE.equals(type);
        }

        public boolean isOAuth2ClientCredentials() {
            return TYPE_OAUTH2_CLIENT_CREDENTIALS.equals(type);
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

        public int effectiveKeepAliveIntervalHours() {
            return keepAliveIntervalHours == null ? DEFAULT_KEEP_ALIVE_INTERVAL_HOURS : keepAliveIntervalHours;
        }

        /** Per-service opt-out; inherits the global switch when unset. */
        public boolean effectiveBackgroundRefreshEnabled(boolean globalEnabled) {
            return backgroundRefreshEnabled == null ? globalEnabled : backgroundRefreshEnabled;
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
            List<String> enabledWriteTools,
            List<ToolNameAlias> toolNameAliases,
            Map<String, ResponseProjectionConfig> responseProjections
    ) {

        @ConstructorBinding
        public ExposeConfig {
            operationIds = copyStringList(operationIds);
            readOverrides = copyStringList(readOverrides);
            enabledWriteTools = copyStringList(enabledWriteTools);
            toolNameAliases = toolNameAliases == null || toolNameAliases.isEmpty()
                    ? List.of()
                    : Collections.unmodifiableList(new java.util.ArrayList<>(toolNameAliases));
            responseProjections = responseProjections == null || responseProjections.isEmpty()
                    ? Map.of()
                    : Collections.unmodifiableMap(new LinkedHashMap<>(responseProjections));
        }

        public ExposeConfig(
                List<String> operationIds,
                List<String> readOverrides,
                List<String> enabledWriteTools
        ) {
            this(operationIds, readOverrides, enabledWriteTools, List.of(), Map.of());
        }
    }

    public record ToolNameAlias(
            String selector,
            String alias
    ) {
    }

    public record ResponseProjectionConfig(
            List<String> includeFields,
            List<String> excludeFields
    ) {

        public ResponseProjectionConfig {
            includeFields = copyStringList(includeFields);
            excludeFields = copyStringList(excludeFields);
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
