package org.arrowcast.apilink.mcp;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;

import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import org.arrowcast.apilink.ApiLinkApplication;
import org.arrowcast.apilink.gateway.AuditLogger;
import org.arrowcast.apilink.oauth.JdbcTokenVault;
import org.arrowcast.apilink.spi.OwnerServiceKey;
import org.arrowcast.apilink.spi.TokenCipher;
import org.arrowcast.apilink.support.MockUpstreamServer;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.boot.testcontainers.service.connection.ServiceConnection;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.web.client.RestClient;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

import static org.assertj.core.api.Assertions.assertThat;

@Testcontainers
@ActiveProfiles("local")
@SpringBootTest(
        classes = ApiLinkApplication.class,
        webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = {
                "management.server.port=0",
                "apilink.oauth.enabled=true",
                "apilink.oauth.public-base-url=http://127.0.0.1:8080",
                "apilink.oauth.active-key-id=v1",
                "apilink.oauth.encryption-keys.v1=YXBpbGluay1sb2NhbC1kZXYtYWVzLTI1Ni1rZXktMDE=",
                "apilink.security.mcp-bearer-tokens[0]=e2e-mcp-token-0123456789abcdef0123456789abcdef",
                "apilink.security.admin-bearer-tokens[0]=e2e-admin-token-0123456789abcdef0123456789abcd",
                "apilink.security.mcp-max-request-bytes=65536",
                "apilink.security.allowed-mcp-origins[0]=https://allowed.client.test",
                "apilink.defaults.max-response-return-bytes=16384",
                "apilink.defaults.rate-limit.per-instance-read-per-minute=50",
                "apilink.defaults.rate-limit.per-instance-write-per-minute=2",
                "apilink.defaults.rate-limit.per-instance-write-per-hour=10",
                "apilink.services.shop.spec-path=classpath:specs/local-mock-commerce-oas30.yaml",
                "apilink.services.shop.spec-sha256=e1aaf788e85cc2f8d6ff5dc9e4441338c07ff3b7c5ab96a097e40bf397b723f8",
                "apilink.services.shop.allowed-hosts[0]=127.0.0.1",
                "apilink.services.shop.auth.type=oauth2-authorization-code",
                "apilink.services.shop.auth.client-id=e2e-shop-client",
                "apilink.services.shop.auth.client-secret=e2e-shop-secret",
                "apilink.services.shop.auth.client-auth-method=client_secret_basic",
                "apilink.services.shop.auth.scopes[0]=orders.read",
                "apilink.services.shop.auth.scopes[1]=notes.write",
                "apilink.services.shop.expose.operation-ids[0]=listOrders",
                "apilink.services.shop.expose.operation-ids[1]=getOrder",
                "apilink.services.shop.expose.operation-ids[2]=createOrderNote",
                "apilink.services.shop.expose.enabled-write-tools[0]=shop__createOrderNote",
                "apilink.services.inventory.spec-path=classpath:specs/local-mock-commerce-oas30.yaml",
                "apilink.services.inventory.spec-sha256=e1aaf788e85cc2f8d6ff5dc9e4441338c07ff3b7c5ab96a097e40bf397b723f8",
                "apilink.services.inventory.allowed-hosts[0]=127.0.0.1",
                "apilink.services.inventory.auth.type=static-header",
                "apilink.services.inventory.auth.header-name=X-Inventory-Key",
                "apilink.services.inventory.auth.header-prefix=",
                "apilink.services.inventory.auth.value=static-inventory-secret-key",
                "apilink.services.inventory.expose.operation-ids[0]=listOrders",
                "apilink.services.billing.spec-path=classpath:specs/local-mock-commerce-oas30.yaml",
                "apilink.services.billing.spec-sha256=e1aaf788e85cc2f8d6ff5dc9e4441338c07ff3b7c5ab96a097e40bf397b723f8",
                "apilink.services.billing.allowed-hosts[0]=127.0.0.1",
                "apilink.services.billing.auth.type=oauth2-client-credentials",
                "apilink.services.billing.auth.client-id=e2e-billing-client",
                "apilink.services.billing.auth.client-secret=e2e-billing-secret",
                "apilink.services.billing.auth.client-auth-method=client_secret_basic",
                "apilink.services.billing.auth.scopes[0]=orders.read",
                "apilink.services.billing.expose.operation-ids[0]=listOrders"
        }
)
class McpEndToEndIT {

    private static final String MCP_TOKEN = "e2e-mcp-token-0123456789abcdef0123456789abcdef";
    private static final String ADMIN_TOKEN = "e2e-admin-token-0123456789abcdef0123456789abcd";

    @Container
    @ServiceConnection
    static final PostgreSQLContainer postgres = new PostgreSQLContainer("postgres:16-alpine");

    private static MockUpstreamServer mockUpstream;

    @BeforeAll
    static void startMockUpstream() throws Exception {
        mockUpstream = MockUpstreamServer.start();
    }

    @AfterAll
    static void stopMockUpstream() {
        if (mockUpstream != null) {
            mockUpstream.close();
        }
    }

    @DynamicPropertySource
    static void registerUpstreamUrls(DynamicPropertyRegistry registry) {
        registry.add("apilink.services.shop.base-url", () -> mockUpstream.baseUrl());
        registry.add("apilink.services.shop.auth.authorize-url", () -> mockUpstream.authorizeUrl());
        registry.add("apilink.services.shop.auth.token-url", () -> mockUpstream.tokenUrl());
        registry.add("apilink.services.inventory.base-url", () -> mockUpstream.baseUrl());
        registry.add("apilink.services.billing.base-url", () -> mockUpstream.baseUrl());
        registry.add("apilink.services.billing.auth.token-url", () -> mockUpstream.tokenUrl());
    }

    @LocalServerPort
    int port;

    @Autowired
    JdbcClient jdbcClient;

    @Autowired
    JdbcTokenVault tokenVault;

    @Autowired
    TokenCipher tokenCipher;

    @Autowired
    ObjectMapper objectMapper;

    @Autowired
    io.micrometer.core.instrument.MeterRegistry meterRegistry;

    @Autowired
    @org.springframework.beans.factory.annotation.Qualifier("mcpSecurityFilterChain")
    org.springframework.security.web.SecurityFilterChain mcpSecurityFilterChain;

    private RestClient mcpClient;

    @BeforeEach
    void setUp() {
        jdbcClient.sql("DELETE FROM oauth_tokens").update();
        jdbcClient.sql("DELETE FROM oauth_pending_flows").update();
        mockUpstream.resetCounters();
        mcpClient = RestClient.builder()
                .baseUrl("http://127.0.0.1:" + port)
                .build();
    }

    @Test
    void initializeHandshakeAdvertisesProxyIdentityCapabilitiesAndInstructions() {
        ResponseEntity<String> res = postMcp(MCP_TOKEN, null, Map.of(
                "jsonrpc", "2.0",
                "id", 1,
                "method", "initialize",
                "params", Map.of(
                        "protocolVersion", "2025-03-26",
                        "capabilities", Map.of(),
                        "clientInfo", Map.of("name", "test", "version", "1")
                )
        ));

        assertThat(res.getStatusCode().value()).isEqualTo(200);
        JsonNode result = objectMapper.readTree(res.getBody()).path("result");
        assertThat(result.path("protocolVersion").asString()).isEqualTo("2025-03-26");
        assertThat(result.path("serverInfo").path("name").asString()).isEqualTo("apilink-mcp-proxy");
        assertThat(result.path("serverInfo").path("version").asString()).isEqualTo("1.0.0");
        JsonNode caps = result.path("capabilities");
        assertThat(caps.has("completions")).isTrue();
        assertThat(caps.path("prompts").path("listChanged").booleanValue()).isFalse();
        assertThat(caps.path("resources").path("subscribe").booleanValue()).isFalse();
        assertThat(caps.path("resources").path("listChanged").booleanValue()).isTrue();
        assertThat(caps.path("tools").path("listChanged").booleanValue()).isTrue();
        assertThat(result.path("instructions").asString())
                .startsWith("This server is a policy-enforced MCP proxy over OpenAPI services.")
                .contains("5. If an upstream call returns 403 or 404");
    }

    @Test
    void listsCompiledAllowlistedToolsAndExcludesDestructiveOrUnoptedOperations() {
        ResponseEntity<String> res = postMcp(MCP_TOKEN, null, Map.of(
                "jsonrpc", "2.0",
                "id", "list-1",
                "method", "tools/list",
                "params", Map.of()
        ));

        assertThat(res.getStatusCode().value()).isEqualTo(200);
        String body = res.getBody();
        assertThat(body)
                .contains("shop__listOrders")
                .contains("shop__getOrder")
                .contains("shop__createOrderNote")
                .contains("inventory__listOrders")
                .contains("billing__listOrders")
                .doesNotContain("shop__deleteOrder")
                .doesNotContain("shop__updatePrice");
    }

    @Test
    void enforcesAuthOriginAnd64KiBBodyGuardrailsOnMcpEndpoint() {
        // 0. Verify McpRequestGuardFilter precedes McpAuditFilter in the /mcp security chain
        java.util.List<jakarta.servlet.Filter> filters = mcpSecurityFilterChain.getFilters();
        int guardIdx = -1;
        int auditIdx = -1;
        for (int i = 0; i < filters.size(); i++) {
            if (filters.get(i) instanceof org.arrowcast.apilink.security.McpRequestGuardFilter) {
                guardIdx = i;
            } else if (filters.get(i) instanceof org.arrowcast.apilink.security.McpAuditFilter) {
                auditIdx = i;
            }
        }
        assertThat(guardIdx).isGreaterThanOrEqualTo(0);
        assertThat(auditIdx).isGreaterThan(guardIdx);

        double invalidBefore = authRejectedCount("INVALID_MCP_TOKEN", "401");
        double originBefore = authRejectedCount("DISALLOWED_MCP_ORIGIN", "403");
        double payloadBefore = authRejectedCount("MCP_PAYLOAD_TOO_LARGE", "413");

        // 1. Admin bearer token rejected on /mcp with 401
        ResponseEntity<String> adminOnMcp = postMcpRaw(ADMIN_TOKEN, null,
                "{\"jsonrpc\":\"2.0\",\"id\":\"a1\",\"method\":\"tools/list\",\"params\":{}}");
        assertThat(adminOnMcp.getStatusCode().value()).isEqualTo(401);
        assertThat(authRejectedCount("INVALID_MCP_TOKEN", "401")).isEqualTo(invalidBefore + 1.0);

        // 2. Disallowed Origin rejected with 403
        ResponseEntity<String> disallowedOrigin = postMcpRaw(MCP_TOKEN, "https://evil.example.com",
                "{\"jsonrpc\":\"2.0\",\"id\":\"o1\",\"method\":\"tools/list\",\"params\":{}}");
        assertThat(disallowedOrigin.getStatusCode().value()).isEqualTo(403);
        assertThat(authRejectedCount("DISALLOWED_MCP_ORIGIN", "403")).isEqualTo(originBefore + 1.0);

        // 3. Allowed Origin permitted with 200 and Access-Control-Allow-Origin
        ResponseEntity<String> allowedOrigin = postMcpRaw(MCP_TOKEN, "https://allowed.client.test",
                "{\"jsonrpc\":\"2.0\",\"id\":\"o2\",\"method\":\"tools/list\",\"params\":{}}");
        assertThat(allowedOrigin.getStatusCode().value()).isEqualTo(200);
        assertThat(allowedOrigin.getHeaders().getFirst(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN))
                .isEqualTo("https://allowed.client.test");
        assertThat(allowedOrigin.getHeaders().getFirst(HttpHeaders.ACCESS_CONTROL_EXPOSE_HEADERS))
                .isEqualTo("X-Correlation-Id");

        // 3b. Allowlisted Origin on invalid token (401) still carries Access-Control-Allow-Origin so browser can read error
        ResponseEntity<String> allowedOrigin401 = postMcpRaw("wrong-token", "https://allowed.client.test",
                "{\"jsonrpc\":\"2.0\",\"id\":\"o3\",\"method\":\"tools/list\",\"params\":{}}");
        assertThat(allowedOrigin401.getStatusCode().value()).isEqualTo(401);
        assertThat(allowedOrigin401.getHeaders().getFirst(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN))
                .isEqualTo("https://allowed.client.test");

        // 3c. Unauthenticated OPTIONS /mcp preflight for allowlisted Origin returns 204 with exact CORS headers
        ResponseEntity<String> preflightOk = mcpClient.options()
                .uri("/mcp")
                .header(HttpHeaders.ORIGIN, "https://allowed.client.test")
                .header(HttpHeaders.ACCESS_CONTROL_REQUEST_METHOD, "POST")
                .header(HttpHeaders.ACCESS_CONTROL_REQUEST_HEADERS, "Authorization, Content-Type, Accept, Mcp-Protocol-Version")
                .exchange((req, res) -> ResponseEntity.status(res.getStatusCode().value())
                        .headers(res.getHeaders()).body(""));
        assertThat(preflightOk.getStatusCode().value()).isEqualTo(204);
        assertThat(preflightOk.getHeaders().getFirst(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN))
                .isEqualTo("https://allowed.client.test");
        assertThat(preflightOk.getHeaders().getFirst(HttpHeaders.ACCESS_CONTROL_ALLOW_METHODS))
                .isEqualTo("POST, OPTIONS");
        assertThat(preflightOk.getHeaders().getFirst(HttpHeaders.ACCESS_CONTROL_ALLOW_CREDENTIALS)).isNull();

        // 3d. Disallowed preflight method and header return 403 + increment bounded auth rejection metrics
        double badMethodBefore = authRejectedCount("DISALLOWED_CORS_METHOD", "403");
        ResponseEntity<String> preflightBadMethod = mcpClient.options()
                .uri("/mcp")
                .header(HttpHeaders.ORIGIN, "https://allowed.client.test")
                .header(HttpHeaders.ACCESS_CONTROL_REQUEST_METHOD, "DELETE")
                .exchange((req, res) -> ResponseEntity.status(res.getStatusCode().value())
                        .headers(res.getHeaders())
                        .body(new String(res.getBody().readAllBytes(), StandardCharsets.UTF_8)));
        assertThat(preflightBadMethod.getStatusCode().value()).isEqualTo(403);
        assertThat(authRejectedCount("DISALLOWED_CORS_METHOD", "403")).isEqualTo(badMethodBefore + 1.0);

        double badHeaderBefore = authRejectedCount("DISALLOWED_CORS_HEADER", "403");
        ResponseEntity<String> preflightBadHeader = mcpClient.options()
                .uri("/mcp")
                .header(HttpHeaders.ORIGIN, "https://allowed.client.test")
                .header(HttpHeaders.ACCESS_CONTROL_REQUEST_METHOD, "POST")
                .header(HttpHeaders.ACCESS_CONTROL_REQUEST_HEADERS, "X-Forbidden-Header")
                .exchange((req, res) -> ResponseEntity.status(res.getStatusCode().value())
                        .headers(res.getHeaders())
                        .body(new String(res.getBody().readAllBytes(), StandardCharsets.UTF_8)));
        assertThat(preflightBadHeader.getStatusCode().value()).isEqualTo(403);
        assertThat(authRejectedCount("DISALLOWED_CORS_HEADER", "403")).isEqualTo(badHeaderBefore + 1.0);

        // 3e. /admin/services never emits CORS headers even with an allowlisted MCP Origin
        ResponseEntity<String> adminWithOrigin = mcpClient.get()
                .uri("/admin/services")
                .header(HttpHeaders.ORIGIN, "https://allowed.client.test")
                .header(HttpHeaders.AUTHORIZATION, "Bearer " + ADMIN_TOKEN)
                .exchange((req, res) -> ResponseEntity.status(res.getStatusCode().value())
                        .headers(res.getHeaders())
                        .body(new String(res.getBody().readAllBytes(), StandardCharsets.UTF_8)));
        assertThat(adminWithOrigin.getStatusCode().value()).isEqualTo(200);
        assertThat(adminWithOrigin.getHeaders().getFirst(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN)).isNull();

        // 4. Oversized > 64 KiB request rejected with 413
        String oversizedBody = "{\"jsonrpc\":\"2.0\",\"id\":\"big\",\"method\":\"tools/list\",\"params\":{\"pad\":\""
                + "x".repeat(70_000) + "\"}}";
        ResponseEntity<String> tooLarge = postMcpRaw(MCP_TOKEN, null, oversizedBody);
        assertThat(tooLarge.getStatusCode().value()).isEqualTo(413);
        assertThat(authRejectedCount("MCP_PAYLOAD_TOO_LARGE", "413")).isEqualTo(payloadBefore + 1.0);
    }

    private double authRejectedCount(String reason, String status) {
        io.micrometer.core.instrument.Counter counter = meterRegistry.find(AuditLogger.METRIC_AUTH_REJECTED)
                .tag("reason", reason)
                .tag("status", status)
                .counter();
        return counter == null ? 0.0 : counter.count();
    }

    @Test
    void executesOAuthReadAndStaticHeaderToolsWithPiiRedactionAndReauthRequiredBeforeLink() {
        // Before OAuth linking -> REAUTH_REQUIRED
        JsonNode unlinked = callTool("shop__listOrders", Map.of());
        assertToolError(unlinked, "REAUTH_REQUIRED", false);

        // Static-header service works immediately with zero DB tokens and redacts PII
        JsonNode staticResult = callTool("inventory__listOrders", Map.of());
        assertThat(staticResult.path("isError").booleanValue()).isFalse();
        String staticText = extractToolText(staticResult);
        assertThat(staticText).contains("ord-1").contains("[REDACTED]").doesNotContain("alice@example.com");

        // Seed active OAuth token for shop and invoke READ tool
        seedActiveShopToken("shop-access-valid");
        JsonNode oauthResult = callTool("shop__listOrders", Map.of());
        assertThat(oauthResult.path("isError").booleanValue()).isFalse();
        String oauthText = extractToolText(oauthResult);
        assertThat(oauthText)
                .contains("ord-1")
                .contains("[REDACTED]")
                .doesNotContain("alice@example.com")
                .doesNotContain("555-867-5309");
        assertThat(mockUpstream.lastAuthHeader()).isEqualTo("Bearer shop-access-valid");
    }

    @Test
    void executesOptInWriteToolEnforcesWriteRateLimitAndEmitsAuditEvents() {
        seedActiveShopToken("shop-write-token");

        Logger auditLog = (Logger) LoggerFactory.getLogger(AuditLogger.class);
        ListAppender<ILoggingEvent> appender = new ListAppender<>();
        appender.start();
        auditLog.addAppender(appender);

        try {
            Map<String, Object> writeArgs = Map.of(
                    "path", Map.of("orderId", "ord-1001"),
                    "body", Map.of("note", "Customer confirmed delivery", "internal", true)
            );

            // Calls 1 & 2 succeed within per-instance-write-per-minute=2
            JsonNode first = callTool("shop__createOrderNote", writeArgs);
            assertThat(first.path("isError").booleanValue()).isFalse();

            JsonNode second = callTool("shop__createOrderNote", writeArgs);
            assertThat(second.path("isError").booleanValue()).isFalse();

            // Call 3 hits Bucket4j write budget -> RATE_LIMITED with retryAfterSeconds
            JsonNode third = callTool("shop__createOrderNote", writeArgs);
            JsonNode thirdError = assertToolError(third, "RATE_LIMITED", true);
            assertThat(thirdError.path("retryAfterSeconds").longValue()).isGreaterThanOrEqualTo(1L);

            assertThat(appender.list)
                    .anyMatch(e -> e.getFormattedMessage().contains("Tool execution attempt"));
            assertThat(appender.list)
                    .anyMatch(e -> e.getFormattedMessage().contains("Tool execution completed"));
            assertThat(appender.list)
                    .anyMatch(e -> e.getFormattedMessage().contains("Tool invocation denied"));
        } finally {
            auditLog.detachAppender(appender);
        }
    }

    @Test
    void logsToolDeniedForUnknownToolAndMapsAllStandardErrorCodes() {
        seedActiveShopToken("shop-error-token");

        // 1. Unknown/disabled tool triggers McpAuditFilter TOOL_DENIED
        Logger auditLog = (Logger) LoggerFactory.getLogger(AuditLogger.class);
        ListAppender<ILoggingEvent> appender = new ListAppender<>();
        appender.start();
        auditLog.addAppender(appender);
        try {
            postMcp(MCP_TOKEN, null, Map.of(
                    "jsonrpc", "2.0",
                    "id", "unk-1",
                    "method", "tools/call",
                    "params", Map.of("name", "shop__deleteOrder", "arguments", Map.of("path", Map.of("orderId", "1")))
            ));
            assertThat(appender.list).anyMatch(e -> e.getFormattedMessage().contains("Tool invocation denied"));
        } finally {
            auditLog.detachAppender(appender);
        }

        // 2. INVALID_ARGUMENTS (schema validation failure & path traversal)
        JsonNode missingPath = callTool("shop__getOrder", Map.of());
        assertToolError(missingPath, "INVALID_ARGUMENTS", false);

        JsonNode traversal = callTool("shop__getOrder", Map.of("path", Map.of("orderId", "../secret")));
        assertToolError(traversal, "INVALID_ARGUMENTS", false);

        // 3. RESPONSE_TOO_LARGE (non-truncatable single object > 16384 bytes)
        mockUpstream.setOpenApiBodyOverride("{\"id\":\"ord-big\",\"blob\":\"" + "Z".repeat(20_000) + "\"}");
        JsonNode tooLarge = callTool("shop__getOrder", Map.of("path", Map.of("orderId", "ord-big")));
        assertToolError(tooLarge, "RESPONSE_TOO_LARGE", false);

        // 4. REDACTION_FAILED (JSON nested deeper than 64 levels)
        String deepJson = "{\"a\":".repeat(70) + "1" + "}".repeat(70);
        mockUpstream.setOpenApiBodyOverride(deepJson);
        JsonNode deepResult = callTool("shop__getOrder", Map.of("path", Map.of("orderId", "ord-deep")));
        assertToolError(deepResult, "REDACTION_FAILED", false);

        // 5. UPSTREAM_ERROR (502 HTML with PII stripped & redacted, retryable=true)
        mockUpstream.setOpenApiStatusOverride(502);
        mockUpstream.setOpenApiBodyOverride("<html><body>Gateway down for alice@example.com</body></html>");
        JsonNode upstreamErr = callTool("shop__getOrder", Map.of("path", Map.of("orderId", "ord-502")));
        JsonNode errPayload = assertToolError(upstreamErr, "UPSTREAM_ERROR", true);
        assertThat(errPayload.path("message").asString())
                .contains("502")
                .contains("[REDACTED]")
                .doesNotContain("<html>")
                .doesNotContain("alice@example.com");
    }

    @Test
    void executesClientCredentialsReadToolWithCachingAnd401RetryOnce() {
        // First call mints a client-credentials access token (zero DB row in oauth_tokens)
        JsonNode first = callTool("billing__listOrders", Map.of());
        assertThat(first.path("isError").booleanValue()).isFalse();
        assertThat(extractToolText(first)).contains("ord-1001").contains("[REDACTED]").doesNotContain("alice@example.com");
        int tokenCallsAfterFirst = mockUpstream.clientCredentialsCalls();
        assertThat(tokenCallsAfterFirst).isEqualTo(1);
        assertThat(mockUpstream.lastAuthHeader()).isEqualTo("Bearer cc-access-1");

        // Second call reuses cached access token without calling /oauth/token again
        JsonNode second = callTool("billing__listOrders", Map.of());
        assertThat(second.path("isError").booleanValue()).isFalse();
        assertThat(mockUpstream.clientCredentialsCalls()).isEqualTo(tokenCallsAfterFirst);

        // Upstream 401 triggers READ-only force-refresh and retries once with a fresh token
        mockUpstream.setFailNextOpenApiWith401(true);
        JsonNode recovered = callTool("billing__listOrders", Map.of());
        assertThat(recovered.path("isError").booleanValue()).isFalse();
        assertThat(mockUpstream.clientCredentialsCalls()).isEqualTo(tokenCallsAfterFirst + 1);
        assertThat(mockUpstream.lastAuthHeader()).isEqualTo("Bearer cc-access-2");
    }

    private void seedActiveShopToken(String accessToken) {
        TokenCipher.EncryptedPayload encAccess = tokenCipher.encrypt(
                "v1",
                accessToken.getBytes(StandardCharsets.UTF_8),
                "default|shop|access_token"
        );
        TokenCipher.EncryptedPayload encRefresh = tokenCipher.encrypt(
                "v1",
                "seed-refresh-token".getBytes(StandardCharsets.UTF_8),
                "default|shop|refresh_token"
        );
        tokenVault.upsertInitialToken(new org.arrowcast.apilink.oauth.OAuthTokenRecord(
                "default",
                "shop",
                org.arrowcast.apilink.oauth.OAuthTokenRecord.Status.ACTIVE,
                encAccess.keyId(),
                encAccess.iv(),
                encAccess.ciphertext(),
                encRefresh.iv(),
                encRefresh.ciphertext(),
                "Bearer",
                "orders.read notes.write",
                Instant.now().plusSeconds(3600),
                null,
                null,
                0L,
                Instant.now()
        ));
    }

    private JsonNode callTool(String toolName, Map<String, Object> arguments) {
        Map<String, Object> params = new LinkedHashMap<>();
        params.put("name", toolName);
        params.put("arguments", arguments);

        ResponseEntity<String> res = postMcp(MCP_TOKEN, null, Map.of(
                "jsonrpc", "2.0",
                "id", "call-" + toolName,
                "method", "tools/call",
                "params", params
        ));
        assertThat(res.getStatusCode().value()).isEqualTo(200);
        JsonNode envelope = objectMapper.readTree(res.getBody());
        return envelope.path("result");
    }

    private JsonNode assertToolError(JsonNode callResult, String expectedCode, boolean expectedRetryable) {
        assertThat(callResult.path("isError").booleanValue()).isTrue();
        JsonNode payload = objectMapper.readTree(extractToolText(callResult));
        assertThat(payload.path("code").asString()).isEqualTo(expectedCode);
        assertThat(payload.path("retryable").booleanValue()).isEqualTo(expectedRetryable);
        return payload;
    }

    private static String extractToolText(JsonNode callResult) {
        JsonNode content = callResult.path("content");
        assertThat(content.isArray()).isTrue();
        assertThat(content.size()).isGreaterThanOrEqualTo(1);
        return content.get(0).path("text").asString();
    }

    private ResponseEntity<String> postMcp(String bearerToken, String origin, Map<String, Object> payload) {
        return postMcpRaw(bearerToken, origin, objectMapper.writeValueAsString(payload));
    }

    private ResponseEntity<String> postMcpRaw(String bearerToken, String origin, String rawJson) {
        RestClient.RequestBodySpec spec = mcpClient.post()
                .uri("/mcp")
                .header(HttpHeaders.AUTHORIZATION, "Bearer " + bearerToken)
                .header(HttpHeaders.ACCEPT, MediaType.APPLICATION_JSON_VALUE + ", " + MediaType.TEXT_EVENT_STREAM_VALUE)
                .contentType(MediaType.APPLICATION_JSON);
        if (origin != null) {
            spec = spec.header(HttpHeaders.ORIGIN, origin);
        }
        return spec.body(rawJson)
                .exchange((req, res) -> ResponseEntity
                        .status(res.getStatusCode().value())
                        .headers(res.getHeaders())
                        .body(new String(res.getBody().readAllBytes(), StandardCharsets.UTF_8)));
    }
}
