package org.arrowcast.apilink.config;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.OptionalLong;

import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import org.arrowcast.apilink.gateway.AuditLogger;
import org.arrowcast.apilink.spi.ActionType;
import org.arrowcast.apilink.spi.CredentialProvider;
import org.arrowcast.apilink.spi.ExecutionContext;
import org.junit.jupiter.api.Test;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.context.annotation.Configuration;
import org.springframework.mock.env.MockEnvironment;

class ApiLinkConfigValidatorTest {

    private static final String MCP_TOKEN = "mcp-token-0123456789abcdef0123456789abcdef";
    private static final String ADMIN_TOKEN = "admin-token-0123456789abcdef0123456789abcd";
    private static final String AES_KEY_32 = Base64.getEncoder()
            .encodeToString("0123456789abcdef0123456789abcdef".getBytes());
    private static final String VALID_SHA256 = "e1aaf788e85cc2f8d6ff5dc9e4441338c07ff3b7c5ab96a097e40bf397b723f8";

    @Test
    void validStaticHeaderConfigurationPasses() {
        ApiLinkProperties props = staticOnlyProperties();
        assertThatCode(() -> validator(props).validate()).doesNotThrowAnyException();
    }

    @Test
    void validOAuthConfigurationPasses() {
        ApiLinkProperties props = oauthEnabledProperties();
        assertThatCode(() -> validator(props).validate()).doesNotThrowAnyException();
    }

    @Test
    void rejectsUnsupportedSchemaVersion() {
        ApiLinkProperties base = staticOnlyProperties();
        ApiLinkProperties props = new ApiLinkProperties(
                2, base.security(), base.oauth(), base.defaults(), base.services());

        assertThatThrownBy(() -> validator(props).validate())
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("apilink.schema-version must be 1");
    }

    @Test
    void refusesToBootWhenLocalAndProdProfilesAreBothActive() {
        MockEnvironment env = new MockEnvironment();
        env.setActiveProfiles("local", "prod");

        assertThatThrownBy(() -> new ApiLinkConfigValidator(staticOnlyProperties(), env).validate())
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("local")
                .hasMessageContaining("prod");
    }

    @Test
    void rejectsShortEmptyAndOverlappingBearerTokensOutsideLocal() {
        ApiLinkProperties base = staticOnlyProperties();

        ApiLinkProperties shortToken = new ApiLinkProperties(
                1,
                new ApiLinkProperties.SecurityProperties(List.of("too-short"), List.of(ADMIN_TOKEN), 65536, List.of()),
                base.oauth(), base.defaults(), base.services()
        );
        assertThatThrownBy(() -> validator(shortToken).validate())
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("at least 32 characters");

        ApiLinkProperties overlapping = new ApiLinkProperties(
                1,
                new ApiLinkProperties.SecurityProperties(List.of(MCP_TOKEN), List.of(MCP_TOKEN), 65536, List.of()),
                base.oauth(), base.defaults(), base.services()
        );
        assertThatThrownBy(() -> validator(overlapping).validate())
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("must be distinct");

        ApiLinkProperties blankToken = new ApiLinkProperties(
                1,
                new ApiLinkProperties.SecurityProperties(List.of(""), List.of(ADMIN_TOKEN), 65536, List.of()),
                base.oauth(), base.defaults(), base.services()
        );
        assertThatThrownBy(() -> validator(blankToken).validate())
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("must not be blank");

        ApiLinkProperties paddedToken = new ApiLinkProperties(
                1,
                new ApiLinkProperties.SecurityProperties(List.of(" " + MCP_TOKEN + "\n"), List.of(ADMIN_TOKEN), 65536, List.of()),
                base.oauth(), base.defaults(), base.services()
        );
        assertThatThrownBy(() -> validator(paddedToken).validate())
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("must not contain whitespace or control characters");

        MockEnvironment localEnv = new MockEnvironment();
        localEnv.setActiveProfiles("local");
        assertThatCode(() -> new ApiLinkConfigValidator(shortToken, localEnv).validate())
                .doesNotThrowAnyException();
        assertThatThrownBy(() -> new ApiLinkConfigValidator(paddedToken, localEnv).validate())
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("whitespace");
    }

    @Test
    void earlyOAuthBootHooksUseSpringBinderAndPreserveYamlReadinessList() {
        // 1. OAuthAutoConfigurationImportFilter recognizes Binder boolean coercions ("yes", " true ")
        MockEnvironment yesEnv = new MockEnvironment().withProperty("apilink.oauth.enabled", "yes");
        OAuthAutoConfigurationImportFilter filter = new OAuthAutoConfigurationImportFilter();
        filter.setEnvironment(yesEnv);
        boolean[] matchesYes = filter.match(
                new String[] { "org.springframework.boot.jdbc.autoconfigure.DataSourceAutoConfiguration" }, null);
        assertThat(matchesYes).containsExactly(true);

        MockEnvironment paddedTrueEnv = new MockEnvironment().withProperty("apilink.oauth.enabled", " true ");
        filter.setEnvironment(paddedTrueEnv);
        boolean[] matchesPadded = filter.match(
                new String[] { "org.springframework.boot.flyway.autoconfigure.FlywayAutoConfiguration" }, null);
        assertThat(matchesPadded).containsExactly(true);

        // 2. OAuthReadinessEnvironmentPostProcessor preserves indexed YAML list entries when appending db
        MockEnvironment listEnv = new MockEnvironment()
                .withProperty("apilink.oauth.enabled", "yes")
                .withProperty("management.endpoint.health.group.readiness.include[0]", "readinessState")
                .withProperty("management.endpoint.health.group.readiness.include[1]", "diskSpace");
        new OAuthReadinessEnvironmentPostProcessor().postProcessEnvironment(listEnv, null);

        List<String> boundInclude = org.springframework.boot.context.properties.bind.Binder.get(listEnv)
                .bind("management.endpoint.health.group.readiness.include",
                        org.springframework.boot.context.properties.bind.Bindable.listOf(String.class))
                .orElse(List.of());
        assertThat(boundInclude).containsExactly("readinessState", "diskSpace", "db");
    }

    @Test
    void rejectsOAuthServiceWhenOAuthVaultIsDisabled() {
        ApiLinkProperties oauthBase = oauthEnabledProperties();
        ApiLinkProperties mismatched = new ApiLinkProperties(
                1,
                oauthBase.security(),
                new ApiLinkProperties.OAuthProperties(false, "", 300, 30, "v1", Map.of()),
                oauthBase.defaults(),
                oauthBase.services()
        );

        assertThatThrownBy(() -> validator(mismatched).validate())
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("apilink.oauth.enabled is false");
    }

    @Test
    void validatesOAuthEncryptionKeysAndPublicBaseUrlWhenEnabled() {
        ApiLinkProperties base = oauthEnabledProperties();

        ApiLinkProperties missingActiveKey = new ApiLinkProperties(
                1,
                base.security(),
                new ApiLinkProperties.OAuthProperties(
                        true, "https://apilink.example.com", 300, 30, "v2", Map.of("v1", AES_KEY_32)),
                base.defaults(),
                base.services()
        );
        assertThatThrownBy(() -> validator(missingActiveKey).validate())
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("active-key-id 'v2'");

        String key16Bytes = Base64.getEncoder().encodeToString("0123456789abcdef".getBytes());
        ApiLinkProperties wrongKeyLength = new ApiLinkProperties(
                1,
                base.security(),
                new ApiLinkProperties.OAuthProperties(
                        true, "https://apilink.example.com", 300, 30, "v1", Map.of("v1", key16Bytes)),
                base.defaults(),
                base.services()
        );
        assertThatThrownBy(() -> validator(wrongKeyLength).validate())
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("exactly 32 bytes");

        ApiLinkProperties invalidBase64 = new ApiLinkProperties(
                1,
                base.security(),
                new ApiLinkProperties.OAuthProperties(
                        true, "https://apilink.example.com", 300, 30, "v1", Map.of("v1", "not!!valid!!base64")),
                base.defaults(),
                base.services()
        );
        assertThatThrownBy(() -> validator(invalidBase64).validate())
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("not valid Base64");

        ApiLinkProperties httpPublicUrl = new ApiLinkProperties(
                1,
                base.security(),
                new ApiLinkProperties.OAuthProperties(
                        true, "http://apilink.example.com", 300, 30, "v1", Map.of("v1", AES_KEY_32)),
                base.defaults(),
                base.services()
        );
        assertThatThrownBy(() -> validator(httpPublicUrl).validate())
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("public-base-url must use https scheme");
    }

    @Test
    void enforcesMaxResponseReturnBytesBounds() {
        ApiLinkProperties base = staticOnlyProperties();

        assertThatCode(() -> validator(withReturnBytes(base, 16_384)).validate()).doesNotThrowAnyException();
        assertThatCode(() -> validator(withReturnBytes(base, 32_768)).validate()).doesNotThrowAnyException();

        assertThatThrownBy(() -> validator(withReturnBytes(base, 16_383)).validate())
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("max-response-return-bytes");
        assertThatThrownBy(() -> validator(withReturnBytes(base, 32_769)).validate())
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("max-response-return-bytes");
    }

    @Test
    void validatesCustomRe2jPatternsAndBuiltInPatterns() {
        ApiLinkProperties base = staticOnlyProperties();

        ApiLinkProperties badRegex = withPii(base, new ApiLinkProperties.PiiRedactionProperties(
                true, "[REDACTED]", List.of("email"), List.of(), List.of("email"), Map.of("broken", "[unclosed(")));
        assertThatThrownBy(() -> validator(badRegex).validate())
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("not a valid RE2J pattern");

        ApiLinkProperties badBuiltIn = withPii(base, new ApiLinkProperties.PiiRedactionProperties(
                true, "[REDACTED]", List.of("email"), List.of(), List.of("credit_card_typo"), Map.of()));
        assertThatThrownBy(() -> validator(badBuiltIn).validate())
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("unsupported entry");

        ApiLinkProperties blankFieldName = withPii(base, new ApiLinkProperties.PiiRedactionProperties(
                true, "[REDACTED]", List.of(" "), List.of(), List.of("email"), Map.of()));
        assertThatThrownBy(() -> validator(blankFieldName).validate())
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("field-names[0] must not be blank");

        ApiLinkProperties blankExcludeField = withPii(base, new ApiLinkProperties.PiiRedactionProperties(
                true, "[REDACTED]", List.of("email"), List.of(""), List.of("email"), Map.of()));
        assertThatThrownBy(() -> validator(blankExcludeField).validate())
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("exclude-field-names[0] must not be blank");

        ApiLinkProperties validCustom = withPii(base, new ApiLinkProperties.PiiRedactionProperties(
                true, "[REDACTED]", List.of("email"), List.of("nextPageToken"), List.of("email", "jwt"), Map.of("orderToken", "ORD-[0-9]{6}")));
        assertThatCode(() -> validator(validCustom).validate()).doesNotThrowAnyException();
    }

    @Test
    void enforcesLocalSpecPathsSha256HttpsAllowedHostsAndNonEmptyOperationIds() {
        ApiLinkProperties base = staticOnlyProperties();
        ApiLinkProperties.ServiceConfig valid = base.services().get("inventory");

        ApiLinkProperties remoteSpec = withService(base, "inventory", new ApiLinkProperties.ServiceConfig(
                "https://evil.example.com/openapi.yaml", valid.specSha256(), valid.baseUrl(),
                valid.allowedHosts(), null, null, valid.auth(), valid.expose()));
        assertThatThrownBy(() -> validator(remoteSpec).validate())
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("classpath: or file:");

        ApiLinkProperties badSha = withService(base, "inventory", new ApiLinkProperties.ServiceConfig(
                valid.specPath(), "not-a-sha256", valid.baseUrl(),
                valid.allowedHosts(), null, null, valid.auth(), valid.expose()));
        assertThatThrownBy(() -> validator(badSha).validate())
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("64-character hexadecimal");

        ApiLinkProperties unlistedHost = withService(base, "inventory", new ApiLinkProperties.ServiceConfig(
                valid.specPath(), valid.specSha256(), "https://other.example.com",
                List.of("api.inventory.example.com"), null, null, valid.auth(), valid.expose()));
        assertThatThrownBy(() -> validator(unlistedHost).validate())
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("must be listed in allowed-hosts");

        ApiLinkProperties rawIpBaseUrl = withService(base, "inventory", new ApiLinkProperties.ServiceConfig(
                valid.specPath(), valid.specSha256(), "https://127.0.0.1",
                List.of("127.0.0.1"), null, null, valid.auth(), valid.expose()));
        assertThatThrownBy(() -> validator(rawIpBaseUrl).validate())
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("raw IP literal");

        ApiLinkProperties shorthandIpBaseUrl = withService(base, "inventory", new ApiLinkProperties.ServiceConfig(
                valid.specPath(), valid.specSha256(), "https://0x7f.0.0.1",
                List.of("0x7f.0.0.1"), null, null, valid.auth(), valid.expose()));
        assertThatThrownBy(() -> validator(shorthandIpBaseUrl).validate())
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("raw IP literal");

        ApiLinkProperties queryBaseUrl = withService(base, "inventory", new ApiLinkProperties.ServiceConfig(
                valid.specPath(), valid.specSha256(), "https://api.inventory.example.com/v1?env=prod",
                valid.allowedHosts(), null, null, valid.auth(), valid.expose()));
        assertThatThrownBy(() -> validator(queryBaseUrl).validate())
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("must not contain query parameters or fragments");

        ApiLinkProperties fragmentBaseUrl = withService(base, "inventory", new ApiLinkProperties.ServiceConfig(
                valid.specPath(), valid.specSha256(), "https://api.inventory.example.com/v1#section",
                valid.allowedHosts(), null, null, valid.auth(), valid.expose()));
        assertThatThrownBy(() -> validator(fragmentBaseUrl).validate())
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("must not contain query parameters or fragments");

        // Local profile: unbracketed "::1" in allowed-hosts matches bracketed "http://[::1]:18089"
        ApiLinkProperties localIpv6 = withService(base, "inventory", new ApiLinkProperties.ServiceConfig(
                valid.specPath(), valid.specSha256(), "http://[::1]:18089",
                List.of("::1"), null, null, valid.auth(), valid.expose()));
        MockEnvironment localEnv = new MockEnvironment();
        localEnv.setActiveProfiles("local");
        assertThatCode(() -> new ApiLinkConfigValidator(localIpv6, localEnv).validate())
                .doesNotThrowAnyException();

        ApiLinkProperties emptyOps = withService(base, "inventory", new ApiLinkProperties.ServiceConfig(
                valid.specPath(), valid.specSha256(), valid.baseUrl(),
                valid.allowedHosts(), null, null, valid.auth(),
                new ApiLinkProperties.ExposeConfig(List.of(), List.of(), List.of())));
        assertThatThrownBy(() -> validator(emptyOps).validate())
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("operation-ids must contain at least one");
    }

    @Test
    void validatesStaticHeaderAndOAuthAuthStrategies() {
        ApiLinkProperties staticBase = staticOnlyProperties();
        ApiLinkProperties.ServiceConfig svc = staticBase.services().get("inventory");

        ApiLinkProperties rawApiKey = withService(staticBase, "inventory", new ApiLinkProperties.ServiceConfig(
                svc.specPath(), svc.specSha256(), svc.baseUrl(), svc.allowedHosts(), null, null,
                new ApiLinkProperties.AuthConfig(
                        "static-header", null, null, null, null, null,
                        null, null, null, null, null, null,
                        "X-API-Key", "", "raw-key-value"),
                svc.expose()));
        assertThatCode(() -> validator(rawApiKey).validate()).doesNotThrowAnyException();

        ApiLinkProperties crlfHeader = withService(staticBase, "inventory", new ApiLinkProperties.ServiceConfig(
                svc.specPath(), svc.specSha256(), svc.baseUrl(), svc.allowedHosts(), null, null,
                new ApiLinkProperties.AuthConfig(
                        "static-header", null, null, null, null, null,
                        null, null, null, null, null, null,
                        "X-API-Key", "", "bad\r\nX-Injected: 1"),
                svc.expose()));
        assertThatThrownBy(() -> validator(crlfHeader).validate())
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("CR/LF");

        ApiLinkProperties oauthBase = oauthEnabledProperties();
        ApiLinkProperties.ServiceConfig shop = oauthBase.services().get("shop");

        ApiLinkProperties missingSecret = withService(oauthBase, "shop", new ApiLinkProperties.ServiceConfig(
                shop.specPath(), shop.specSha256(), shop.baseUrl(), shop.allowedHosts(), null, null,
                new ApiLinkProperties.AuthConfig(
                        "oauth2-authorization-code", "https://auth.shop.example.com/oauth/authorize",
                        "https://auth.shop.example.com/oauth/token", "client-id", "",
                        "client_secret_basic", List.of("orders.read"), " ", true, 60,
                        Map.of(), Map.of(), null, null, null),
                shop.expose()));
        assertThatThrownBy(() -> validator(missingSecret).validate())
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("client-secret must not be blank");

        ApiLinkProperties publicPkceClient = withService(oauthBase, "shop", new ApiLinkProperties.ServiceConfig(
                shop.specPath(), shop.specSha256(), shop.baseUrl(), shop.allowedHosts(), null, null,
                new ApiLinkProperties.AuthConfig(
                        "oauth2-authorization-code", "https://auth.shop.example.com/oauth/authorize",
                        "https://auth.shop.example.com/oauth/token", "client-id", "",
                        "none", List.of("orders.read"), " ", true, 60,
                        Map.of(), Map.of(), null, null, null),
                shop.expose()));
        assertThatCode(() -> validator(publicPkceClient).validate()).doesNotThrowAnyException();
    }

    @Test
    void rejectsUnknownConfigurationFieldsAtBindingTime() {
        ApplicationContextRunner runner = new ApplicationContextRunner()
                .withUserConfiguration(PropertiesBindingTestConfig.class)
                .withPropertyValues(
                        "apilink.schema-version=1",
                        "apilink.security.mcp-bearer-tokens[0]=" + MCP_TOKEN,
                        "apilink.security.admin-bearer-tokens[0]=" + ADMIN_TOKEN,
                        "apilink.unknown-field-typo=true"
                );

        runner.run(context -> {
            assertThat(context).hasFailed();
            assertThat(context.getStartupFailure().getMessage())
                    .contains("apilink");
        });
    }

    @Test
    void redactsSecretsInToStringRepresentations() {
        ApiLinkProperties props = oauthEnabledProperties();
        assertThat(props.security().toString())
                .doesNotContain(MCP_TOKEN)
                .doesNotContain(ADMIN_TOKEN);
        assertThat(props.oauth().toString())
                .doesNotContain(AES_KEY_32);
        assertThat(props.services().get("shop").auth().toString())
                .doesNotContain("shop-secret-value");

        CredentialProvider.ResolvedCredential cred = new CredentialProvider.ResolvedCredential(
                "Authorization", "Bearer super-secret-access-token", OptionalLong.of(3L));
        assertThat(cred.toString())
                .doesNotContain("super-secret-access-token")
                .contains("[REDACTED]");
    }

    @Test
    void auditLoggerRecordsExpectedMicrometerMetricsWithBoundedUnknownToolTag() {
        SimpleMeterRegistry registry = new SimpleMeterRegistry();
        AuditLogger auditLogger = new AuditLogger(registry);
        ExecutionContext ctx = new ExecutionContext("default", "MCP_CLIENT", "runtime-token", "corr-1", "mcp-1", "req-1");

        ch.qos.logback.classic.Logger auditLog =
                (ch.qos.logback.classic.Logger) org.slf4j.LoggerFactory.getLogger(AuditLogger.class);
        ch.qos.logback.core.read.ListAppender<ch.qos.logback.classic.spi.ILoggingEvent> appender =
                new ch.qos.logback.core.read.ListAppender<>();
        appender.start();
        auditLog.addAppender(appender);
        try {
            auditLogger.logToolResult(
                    ctx, "shop", "shop__listOrders", "/orders", ActionType.READ,
                    "GET", "ALLOWED", "up-1", 200, 42L, 30L, 2, false, 512);
            auditLogger.logToolDenied(
                    ctx, "", "untrusted-attacker-tool-name", "", "POST", "UNKNOWN_TOOL", 3L, false);
            auditLogger.logOAuthReauthRequired("default", "shop", "invalid_grant");
            auditLogger.logOAuthRefreshFailed("default", "shop", "db_timeout", true);
            auditLogger.logAuthRejected("/mcp", 401, "INVALID_MCP_TOKEN", "corr-auth-1");
            auditLogger.logAuthRejected("/mcp", 403, "UNBOUNDED_CUSTOM_REASON", "corr-auth-2");
            auditLogger.logOAuthKeysRotated("v2", 3, 1, 0, "corr-rot-1");

            assertThat(registry.get(AuditLogger.METRIC_TOOL_CALLS)
                    .tag("tool", "shop__listOrders").tag("method", "GET").tag("outcome", "ALLOWED")
                    .counter().count()).isEqualTo(1.0);
            assertThat(registry.get(AuditLogger.METRIC_TOOL_CALLS)
                    .tag("tool", "_unknown").tag("outcome", "UNKNOWN_TOOL")
                    .counter().count()).isEqualTo(1.0);
            assertThat(registry.get(AuditLogger.METRIC_PII_REDACTIONS)
                    .tag("tool", "shop__listOrders").counter().count()).isEqualTo(2.0);
            assertThat(registry.get(AuditLogger.METRIC_TOOL_DURATION)
                    .tag("tool", "shop__listOrders").timer().count()).isEqualTo(1L);
            assertThat(registry.get(AuditLogger.METRIC_UPSTREAM_DURATION)
                    .tag("tool", "shop__listOrders").timer().count()).isEqualTo(1L);
            assertThat(registry.get(AuditLogger.METRIC_OAUTH_REAUTH_REQUIRED)
                    .tag("service", "shop").counter().count()).isEqualTo(1.0);
            assertThat(registry.get(AuditLogger.METRIC_OAUTH_REFRESH_PERSIST_FAILURES)
                    .tag("service", "shop").counter().count()).isEqualTo(1.0);
            assertThat(registry.get(AuditLogger.METRIC_AUTH_REJECTED)
                    .tag("reason", "INVALID_MCP_TOKEN").tag("status", "401")
                    .counter().count()).isEqualTo(1.0);
            assertThat(registry.get(AuditLogger.METRIC_AUTH_REJECTED)
                    .tag("reason", "_unknown").tag("status", "403")
                    .counter().count()).isEqualTo(1.0);

            assertThat(appender.list)
                    .filteredOn(e -> e.getKeyValuePairs() != null
                            && e.getKeyValuePairs().stream()
                            .anyMatch(kv -> "event_type".equals(kv.key)
                                    && AuditLogger.EVENT_AUTH_REJECTED.equals(kv.value)))
                    .hasSize(2)
                    .allSatisfy(event -> {
                        assertThat(event.getKeyValuePairs())
                                .anyMatch(kv -> "request_path".equals(kv.key) && "/mcp".equals(kv.value))
                                .anyMatch(kv -> "http_status".equals(kv.key))
                                .noneMatch(kv -> "path_template".equals(kv.key))
                                .noneMatch(kv -> "upstream_status".equals(kv.key));
                    });

            assertThat(appender.list)
                    .anySatisfy(event -> assertThat(event.getKeyValuePairs())
                            .anyMatch(kv -> "event_type".equals(kv.key)
                                    && AuditLogger.EVENT_OAUTH_KEYS_ROTATED.equals(kv.value))
                            .anyMatch(kv -> "active_key_id".equals(kv.key) && "v2".equals(kv.value))
                            .anyMatch(kv -> "rotated_count".equals(kv.key) && Integer.valueOf(3).equals(kv.value)));
        } finally {
            auditLog.detachAppender(appender);
        }
    }

    @Configuration(proxyBeanMethods = false)
    @EnableConfigurationProperties(ApiLinkProperties.class)
    static class PropertiesBindingTestConfig {
    }

    private static ApiLinkConfigValidator validator(ApiLinkProperties props) {
        return new ApiLinkConfigValidator(props, new MockEnvironment());
    }

    private static ApiLinkProperties staticOnlyProperties() {
        ApiLinkProperties.ServiceConfig inventory = new ApiLinkProperties.ServiceConfig(
                "classpath:specs/local-mock-commerce-oas30.yaml",
                VALID_SHA256,
                "https://api.inventory.example.com",
                List.of("api.inventory.example.com"),
                3000,
                15000,
                new ApiLinkProperties.AuthConfig(
                        "static-header", null, null, null, null, null,
                        null, null, null, null, null, null,
                        "Authorization", "Bearer ", "static-secret-value"),
                new ApiLinkProperties.ExposeConfig(List.of("listOrders"), List.of(), List.of())
        );

        return new ApiLinkProperties(
                1,
                new ApiLinkProperties.SecurityProperties(List.of(MCP_TOKEN), List.of(ADMIN_TOKEN), 65536, List.of()),
                new ApiLinkProperties.OAuthProperties(false, "", 300, 30, "v1", Map.of("v1", "")),
                ApiLinkProperties.DefaultsProperties.standard(),
                Map.of("inventory", inventory)
        );
    }

    private static ApiLinkProperties oauthEnabledProperties() {
        ApiLinkProperties.ServiceConfig shop = new ApiLinkProperties.ServiceConfig(
                "classpath:specs/local-mock-commerce-oas30.yaml",
                VALID_SHA256,
                "https://api.shop.example.com",
                List.of("api.shop.example.com", "auth.shop.example.com"),
                3000,
                15000,
                new ApiLinkProperties.AuthConfig(
                        "oauth2-authorization-code",
                        "https://auth.shop.example.com/oauth/authorize",
                        "https://auth.shop.example.com/oauth/token",
                        "shop-client-id",
                        "shop-secret-value",
                        "client_secret_basic",
                        List.of("orders.read"),
                        " ",
                        true,
                        60,
                        Map.of(),
                        Map.of(),
                        null,
                        null,
                        null),
                new ApiLinkProperties.ExposeConfig(List.of("listOrders"), List.of(), List.of())
        );

        return new ApiLinkProperties(
                1,
                new ApiLinkProperties.SecurityProperties(List.of(MCP_TOKEN), List.of(ADMIN_TOKEN), 65536, List.of()),
                new ApiLinkProperties.OAuthProperties(
                        true, "https://apilink.example.com", 300, 30, "v1", Map.of("v1", AES_KEY_32)),
                ApiLinkProperties.DefaultsProperties.standard(),
                Map.of("shop", shop)
        );
    }

    private static ApiLinkProperties withReturnBytes(ApiLinkProperties base, int returnBytes) {
        ApiLinkProperties.DefaultsProperties d = base.defaults();
        return new ApiLinkProperties(
                base.schemaVersion(),
                base.security(),
                base.oauth(),
                new ApiLinkProperties.DefaultsProperties(
                        d.maxToolsPerService(), d.maxDescriptionChars(), d.connectTimeoutMs(), d.readTimeoutMs(),
                        d.maxResponseReadBytes(), returnBytes, d.rateLimit(), d.piiRedaction(), d.audit()),
                base.services()
        );
    }

    private static ApiLinkProperties withPii(
            ApiLinkProperties base,
            ApiLinkProperties.PiiRedactionProperties pii
    ) {
        ApiLinkProperties.DefaultsProperties d = base.defaults();
        return new ApiLinkProperties(
                base.schemaVersion(),
                base.security(),
                base.oauth(),
                new ApiLinkProperties.DefaultsProperties(
                        d.maxToolsPerService(), d.maxDescriptionChars(), d.connectTimeoutMs(), d.readTimeoutMs(),
                        d.maxResponseReadBytes(), d.maxResponseReturnBytes(), d.rateLimit(), pii, d.audit()),
                base.services()
        );
    }

    private static ApiLinkProperties withService(
            ApiLinkProperties base,
            String id,
            ApiLinkProperties.ServiceConfig service
    ) {
        return new ApiLinkProperties(
                base.schemaVersion(),
                base.security(),
                base.oauth(),
                base.defaults(),
                Map.of(id, service)
        );
    }
}
