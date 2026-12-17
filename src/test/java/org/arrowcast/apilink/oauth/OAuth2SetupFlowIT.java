package org.arrowcast.apilink.oauth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;

import jakarta.servlet.http.Cookie;
import org.arrowcast.apilink.ApiLinkApplication;
import org.arrowcast.apilink.spi.OwnerServiceKey;
import org.arrowcast.apilink.support.MockUpstreamServer;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.testcontainers.service.connection.ServiceConnection;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

@Testcontainers
@ActiveProfiles("local")
@AutoConfigureMockMvc
@SpringBootTest(
        classes = ApiLinkApplication.class,
        webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = {
                "management.server.port=0",
                "apilink.oauth.enabled=true",
                "apilink.oauth.public-base-url=http://127.0.0.1:8080",
                "apilink.oauth.public-endpoint-requests-per-minute=10",
                "apilink.oauth.active-key-id=v2",
                "apilink.oauth.encryption-keys.v1=YXBpbGluay1sb2NhbC1kZXYtYWVzLTI1Ni1rZXktMDE=",
                "apilink.oauth.encryption-keys.v2=YXBpbGluay1sb2NhbC1kZXYtYWVzLTI1Ni1rZXktMDI=",
                "apilink.security.mcp-bearer-tokens[0]=setup-mcp-token-0123456789abcdef0123456789abcdef",
                "apilink.security.admin-bearer-tokens[0]=setup-admin-token-0123456789abcdef0123456789abcd",
                "apilink.services.shop.spec-path=classpath:specs/local-mock-commerce-oas30.yaml",
                "apilink.services.shop.spec-sha256=e1aaf788e85cc2f8d6ff5dc9e4441338c07ff3b7c5ab96a097e40bf397b723f8",
                "apilink.services.shop.allowed-hosts[0]=127.0.0.1",
                "apilink.services.shop.auth.type=oauth2-authorization-code",
                "apilink.services.shop.auth.client-id=setup-shop-client",
                "apilink.services.shop.auth.client-secret=setup-shop-secret",
                "apilink.services.shop.auth.client-auth-method=client_secret_basic",
                "apilink.services.shop.auth.scopes[0]=orders.read",
                "apilink.services.shop.expose.operation-ids[0]=listOrders",
                "apilink.services.shop.expose.enabled-write-tools=",
                "apilink.services.shop2.spec-path=classpath:specs/local-mock-commerce-oas30.yaml",
                "apilink.services.shop2.spec-sha256=e1aaf788e85cc2f8d6ff5dc9e4441338c07ff3b7c5ab96a097e40bf397b723f8",
                "apilink.services.shop2.allowed-hosts[0]=127.0.0.1",
                "apilink.services.shop2.auth.type=oauth2-authorization-code",
                "apilink.services.shop2.auth.client-id=setup-shop2-client",
                "apilink.services.shop2.auth.client-secret=setup-shop2-secret",
                "apilink.services.shop2.auth.client-auth-method=client_secret_post",
                "apilink.services.shop2.auth.scopes[0]=orders.read",
                "apilink.services.shop2.expose.operation-ids[0]=listOrders",
                "apilink.services.inventory.spec-path=classpath:specs/local-mock-commerce-oas30.yaml",
                "apilink.services.inventory.spec-sha256=e1aaf788e85cc2f8d6ff5dc9e4441338c07ff3b7c5ab96a097e40bf397b723f8",
                "apilink.services.inventory.allowed-hosts[0]=127.0.0.1",
                "apilink.services.inventory.auth.type=static-header",
                "apilink.services.inventory.auth.header-name=X-Inventory-Key",
                "apilink.services.inventory.auth.value=inventory-static-secret-value",
                "apilink.services.inventory.expose.operation-ids[0]=listOrders"
        }
)
class OAuth2SetupFlowIT {

    private static final String MCP_TOKEN = "setup-mcp-token-0123456789abcdef0123456789abcdef";
    private static final String ADMIN_TOKEN = "setup-admin-token-0123456789abcdef0123456789abcd";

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
        registry.add("apilink.services.shop2.base-url", () -> mockUpstream.baseUrl());
        registry.add("apilink.services.shop2.auth.authorize-url", () -> mockUpstream.authorizeUrl());
        registry.add("apilink.services.shop2.auth.token-url", () -> mockUpstream.tokenUrl());
        registry.add("apilink.services.inventory.base-url", () -> mockUpstream.baseUrl());
    }

    @Autowired
    MockMvc mockMvc;

    @Autowired
    JdbcTokenVault tokenVault;

    @Autowired
    OAuth2TokenCoordinator tokenCoordinator;

    @Autowired
    org.arrowcast.apilink.spi.TokenCipher tokenCipher;

    @Autowired
    JdbcClient jdbcClient;

    @Autowired
    ObjectMapper objectMapper;

    @BeforeEach
    void resetState() {
        jdbcClient.sql("DELETE FROM oauth_tokens").update();
        jdbcClient.sql("DELETE FROM oauth_pending_flows").update();
        mockUpstream.resetCounters();
    }

    @Test
    void completesEndToEndCuj1WithParallelTabCookieIsolationAndQueryScrubbing() throws Exception {
        // Start two flows in parallel (shop + shop2)
        String shopLaunchPath = startFlow("shop");
        String shop2LaunchPath = startFlow("shop2");

        MvcResult shopLaunch = mockMvc.perform(get(shopLaunchPath).with(req -> {
                    req.setRemoteAddr("10.0.1.1");
                    return req;
                }))
                .andExpect(status().isFound())
                .andExpect(header().string(HttpHeaders.CACHE_CONTROL, "no-store"))
                .andExpect(header().string("Referrer-Policy", "no-referrer"))
                .andReturn();

        MvcResult shop2Launch = mockMvc.perform(get(shop2LaunchPath).with(req -> {
                    req.setRemoteAddr("10.0.1.1");
                    return req;
                }))
                .andExpect(status().isFound())
                .andReturn();

        // Verify per-service cookie Path isolation
        String shopSetCookie = shopLaunch.getResponse().getHeader(HttpHeaders.SET_COOKIE);
        String shop2SetCookie = shop2Launch.getResponse().getHeader(HttpHeaders.SET_COOKIE);
        assertThat(shopSetCookie)
                .contains("Path=/oauth/shop/callback")
                .contains("HttpOnly")
                .contains("SameSite=Lax");
        assertThat(shop2SetCookie)
                .contains("Path=/oauth/shop2/callback");

        Map<String, String> shopQuery = parseQuery(URI.create(shopLaunch.getResponse().getHeader(HttpHeaders.LOCATION)));
        Map<String, String> shop2Query = parseQuery(URI.create(shop2Launch.getResponse().getHeader(HttpHeaders.LOCATION)));
        assertThat(shopQuery.get("code_challenge_method")).isEqualTo("S256");
        assertThat(shopQuery.get("code_challenge")).isNotBlank();
        assertThat(shopQuery.get("state")).isNotBlank();

        Cookie shopCookie = new Cookie(OAuth2SetupController.BINDING_COOKIE_NAME, extractCookieValue(shopSetCookie));
        Cookie shop2Cookie = new Cookie(OAuth2SetupController.BINDING_COOKIE_NAME, extractCookieValue(shop2SetCookie));

        // Replaying the consumed launch ticket must fail closed with 403
        mockMvc.perform(get(shopLaunchPath).with(req -> {
                    req.setRemoteAddr("10.0.1.1");
                    return req;
                }))
                .andExpect(status().isForbidden());

        // Callback with wrong cookie must fail closed with 403 (and must NOT consume valid flow!)
        mockMvc.perform(get("/oauth/shop/callback")
                        .param("code", "auth-code-shop")
                        .param("state", shopQuery.get("state"))
                        .cookie(shop2Cookie)
                        .with(req -> {
                            req.setRemoteAddr("10.0.1.1");
                            return req;
                        }))
                .andExpect(status().isForbidden());

        // Complete both callbacks cleanly with their respective isolated cookies
        MvcResult shopCallback = mockMvc.perform(get("/oauth/shop/callback")
                        .queryParam("code", "auth-code-shop")
                        .queryParam("state", shopQuery.get("state"))
                        .cookie(shopCookie)
                        .with(req -> {
                            req.setRemoteAddr("10.0.1.1");
                            return req;
                        }))
                .andExpect(status().isOk())
                .andExpect(header().string(HttpHeaders.CACHE_CONTROL, "no-store"))
                .andExpect(header().string("Referrer-Policy", "no-referrer"))
                .andReturn();

        assertThat(shopCallback.getResponse().getHeader(HttpHeaders.SET_COOKIE)).contains("Max-Age=0");
        // Verify OAuthQueryScrubbingFilter masked query string without breaking @RequestParam binding
        assertThat(shopCallback.getRequest().getAttribute(OAuthQueryScrubbingFilter.SANITIZED_URI_ATTRIBUTE))
                .isEqualTo("/oauth/shop/callback");

        mockMvc.perform(get("/oauth/shop2/callback")
                        .queryParam("code", "auth-code-shop2")
                        .queryParam("state", shop2Query.get("state"))
                        .cookie(shop2Cookie)
                        .with(req -> {
                            req.setRemoteAddr("10.0.1.1");
                            return req;
                        }))
                .andExpect(status().isOk());

        assertThat(tokenVault.findToken(OwnerServiceKey.forDefaultOwner("shop")))
                .isPresent()
                .get()
                .extracting(OAuthTokenRecord::status)
                .isEqualTo(OAuthTokenRecord.Status.ACTIVE);
        assertThat(tokenVault.findToken(OwnerServiceKey.forDefaultOwner("shop2")))
                .isPresent()
                .get()
                .extracting(OAuthTokenRecord::status)
                .isEqualTo(OAuthTokenRecord.Status.ACTIVE);
        assertThat(mockUpstream.tokenExchangeCalls()).isEqualTo(2);
    }

    @Test
    void handlesRfc6749ErrorCallbackWithoutLeakingErrorDescription() throws Exception {
        String launchPath = startFlow("shop");

        // V2 migration: pre-launch row has NULL state_hash and NULL browser_binding_hash
        Long nullStateRows = jdbcClient.sql(
                        "SELECT COUNT(*) FROM oauth_pending_flows WHERE state_hash IS NULL AND browser_binding_hash IS NULL")
                .query(Long.class).single();
        assertThat(nullStateRows).isEqualTo(1L);

        MvcResult launch = mockMvc.perform(get(launchPath).with(req -> {
                    req.setRemoteAddr("10.0.2.1");
                    return req;
                }))
                .andExpect(status().isFound())
                .andReturn();
        Map<String, String> query = parseQuery(URI.create(launch.getResponse().getHeader(HttpHeaders.LOCATION)));
        Cookie bindingCookie = new Cookie(
                OAuth2SetupController.BINDING_COOKIE_NAME,
                extractCookieValue(launch.getResponse().getHeader(HttpHeaders.SET_COOKIE))
        );

        // 1. Forged/cookie-less error callback must NOT delete the legitimate user's pending flow
        MvcResult unauthenticatedError = mockMvc.perform(get("/oauth/shop/callback")
                        .queryParam("error", "access_denied")
                        .queryParam("error_description", "sensitive-idp-secret-detail")
                        .queryParam("state", query.get("state"))
                        .with(req -> {
                            req.setRemoteAddr("10.0.2.1");
                            return req;
                        }))
                .andExpect(status().isBadRequest())
                .andExpect(header().string(HttpHeaders.CACHE_CONTROL, "no-store"))
                .andExpect(header().string("Referrer-Policy", "no-referrer"))
                .andReturn();

        assertThat(unauthenticatedError.getResponse().getContentAsString()).doesNotContain("sensitive-idp-secret-detail");
        Long stillPending = jdbcClient.sql("SELECT COUNT(*) FROM oauth_pending_flows").query(Long.class).single();
        assertThat(stillPending).isEqualTo(1L);

        // 2. Error callback WITH matching browser-binding cookie cleanly deletes the pending flow and clears cookie
        MvcResult boundError = mockMvc.perform(get("/oauth/shop/callback")
                        .queryParam("error", "access_denied")
                        .queryParam("error_description", "sensitive-idp-secret-detail")
                        .queryParam("state", query.get("state"))
                        .cookie(bindingCookie)
                        .with(req -> {
                            req.setRemoteAddr("10.0.2.1");
                            return req;
                        }))
                .andExpect(status().isBadRequest())
                .andExpect(header().string(HttpHeaders.CACHE_CONTROL, "no-store"))
                .andExpect(header().string("Referrer-Policy", "no-referrer"))
                .andReturn();

        assertThat(boundError.getResponse().getContentAsString()).doesNotContain("sensitive-idp-secret-detail");
        assertThat(boundError.getResponse().getHeader(HttpHeaders.SET_COOKIE)).contains("Max-Age=0");
        Long remaining = jdbcClient.sql("SELECT COUNT(*) FROM oauth_pending_flows").query(Long.class).single();
        assertThat(remaining).isZero();
    }

    @Test
    void rotatesTokenVaultRowsToActiveEncryptionKeyAndEnforcesAdminAuth() throws Exception {
        // Seed a token encrypted under the old key "v1"
        org.arrowcast.apilink.spi.TokenCipher.EncryptedPayload encAccess = tokenCipher.encrypt(
                "v1",
                "legacy-access-secret".getBytes(StandardCharsets.UTF_8),
                AesGcmKeyRingTokenCipher.accessTokenAad("default", "shop")
        );
        org.arrowcast.apilink.spi.TokenCipher.EncryptedPayload encRefresh = tokenCipher.encrypt(
                "v1",
                "legacy-refresh-secret".getBytes(StandardCharsets.UTF_8),
                AesGcmKeyRingTokenCipher.refreshTokenAad("default", "shop")
        );
        tokenVault.upsertInitialToken(new OAuthTokenRecord(
                "default",
                "shop",
                OAuthTokenRecord.Status.ACTIVE,
                "v1",
                encAccess.iv(),
                encAccess.ciphertext(),
                encRefresh.iv(),
                encRefresh.ciphertext(),
                "Bearer",
                "orders.read",
                java.time.Instant.now().plusSeconds(3600),
                java.time.Instant.now().plusSeconds(86400),
                null,
                0L,
                java.time.Instant.now()
        ));

        // Runtime MCP token must be rejected with 401
        mockMvc.perform(post("/admin/oauth/rotate-keys")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + MCP_TOKEN))
                .andExpect(status().isUnauthorized())
                .andExpect(header().string(HttpHeaders.WWW_AUTHENTICATE, "Bearer"));

        // Admin token rotates the v1 row to active key v2
        MvcResult firstRotate = mockMvc.perform(post("/admin/oauth/rotate-keys")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + ADMIN_TOKEN))
                .andExpect(status().isOk())
                .andExpect(header().string(HttpHeaders.CACHE_CONTROL, "no-store"))
                .andReturn();
        JsonNode firstBody = objectMapper.readTree(firstRotate.getResponse().getContentAsString());
        assertThat(firstBody.get("activeKeyId").asString()).isEqualTo("v2");
        assertThat(firstBody.get("rotatedCount").intValue()).isEqualTo(1);
        assertThat(firstBody.get("skippedCount").intValue()).isZero();
        assertThat(firstBody.get("failedCount").intValue()).isZero();

        OAuthTokenRecord rotated = tokenVault.findToken(OwnerServiceKey.forDefaultOwner("shop")).orElseThrow();
        assertThat(rotated.keyId()).isEqualTo("v2");
        assertThat(rotated.version()).isEqualTo(0L);

        // Verify decryption succeeds using ONLY v2 (proving v1 can be retired safely)
        AesGcmKeyRingTokenCipher v2OnlyCipher = new AesGcmKeyRingTokenCipher(
                Map.of("v2", "YXBpbGluay1sb2NhbC1kZXYtYWVzLTI1Ni1rZXktMDI=")
        );
        String decryptedAccess = new String(
                v2OnlyCipher.decrypt(
                        rotated.keyId(), rotated.accessTokenIv(), rotated.accessTokenCt(),
                        AesGcmKeyRingTokenCipher.accessTokenAad("default", "shop")
                ),
                StandardCharsets.UTF_8
        );
        String decryptedRefresh = new String(
                v2OnlyCipher.decrypt(
                        rotated.keyId(), rotated.refreshTokenIv(), rotated.refreshTokenCt(),
                        AesGcmKeyRingTokenCipher.refreshTokenAad("default", "shop")
                ),
                StandardCharsets.UTF_8
        );
        assertThat(decryptedAccess).isEqualTo("legacy-access-secret");
        assertThat(decryptedRefresh).isEqualTo("legacy-refresh-secret");

        // Second invocation is idempotent (no remaining non-v2 rows)
        MvcResult secondRotate = mockMvc.perform(post("/admin/oauth/rotate-keys")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + ADMIN_TOKEN))
                .andExpect(status().isOk())
                .andReturn();
        JsonNode secondBody = objectMapper.readTree(secondRotate.getResponse().getContentAsString());
        assertThat(secondBody.get("rotatedCount").intValue()).isZero();
        assertThat(secondBody.get("skippedCount").intValue()).isZero();
        assertThat(secondBody.get("failedCount").intValue()).isZero();

        // Force-refresh after key-only rotation must still run because semantic version stayed 0
        mockUpstream.setTokenDelayMs(0);
        mockUpstream.setRefreshMode(MockUpstreamServer.RefreshMode.ROTATE_REFRESH);
        org.arrowcast.apilink.spi.CredentialProvider.ResolvedCredential forced =
                tokenCoordinator.forceRefreshIfVersionMatches(OwnerServiceKey.forDefaultOwner("shop"), 0L);
        assertThat(forced.headerValue()).startsWith("Bearer access-refreshed-");
        assertThat(forced.tokenVersion()).hasValue(1L);
        assertThat(mockUpstream.refreshCalls()).isEqualTo(1);
    }

    @Test
    void concurrentCrossReplicaKeyRotationDoesNotCauseRefreshCasConflictOrLoseRotatedRefreshToken() throws Exception {
        OwnerServiceKey shopKey = OwnerServiceKey.forDefaultOwner("shop");
        org.arrowcast.apilink.spi.TokenCipher.EncryptedPayload encAccess = tokenCipher.encrypt(
                "v1",
                "expired-access-v0".getBytes(StandardCharsets.UTF_8),
                AesGcmKeyRingTokenCipher.accessTokenAad("default", "shop")
        );
        org.arrowcast.apilink.spi.TokenCipher.EncryptedPayload encRefresh = tokenCipher.encrypt(
                "v1",
                "single-use-refresh-v0".getBytes(StandardCharsets.UTF_8),
                AesGcmKeyRingTokenCipher.refreshTokenAad("default", "shop")
        );
        tokenVault.upsertInitialToken(new OAuthTokenRecord(
                "default",
                "shop",
                OAuthTokenRecord.Status.ACTIVE,
                "v1",
                encAccess.iv(),
                encAccess.ciphertext(),
                encRefresh.iv(),
                encRefresh.ciphertext(),
                "Bearer",
                "orders.read",
                java.time.Instant.now().minusSeconds(30),
                java.time.Instant.now().plusSeconds(86400),
                null,
                0L,
                java.time.Instant.now()
        ));

        mockUpstream.setTokenDelayMs(350);
        mockUpstream.setRefreshMode(MockUpstreamServer.RefreshMode.ROTATE_REFRESH);

        java.util.concurrent.ExecutorService pool = java.util.concurrent.Executors.newSingleThreadExecutor();
        try {
            java.util.concurrent.Future<org.arrowcast.apilink.spi.CredentialProvider.ResolvedCredential> inFlight =
                    pool.submit(() -> tokenCoordinator.resolve(shopKey));
            // Let refresh complete Tx 1 (reading version 0, key v1) and enter slow IdP HTTP call
            Thread.sleep(100);

            // Simulate a peer replica running key-only rotation (v1 -> v2) directly against Postgres while HTTP is in flight
            OAuthTokenRecord snapshot = tokenVault.findToken(shopKey).orElseThrow();
            org.arrowcast.apilink.spi.TokenCipher.EncryptedPayload reencAccess = tokenCipher.encrypt(
                    "v2",
                    "expired-access-v0".getBytes(StandardCharsets.UTF_8),
                    AesGcmKeyRingTokenCipher.accessTokenAad("default", "shop")
            );
            org.arrowcast.apilink.spi.TokenCipher.EncryptedPayload reencRefresh = tokenCipher.encrypt(
                    "v2",
                    "single-use-refresh-v0".getBytes(StandardCharsets.UTF_8),
                    AesGcmKeyRingTokenCipher.refreshTokenAad("default", "shop")
            );
            boolean rotated = tokenVault.reencryptToken(new OAuthTokenRecord(
                    snapshot.ownerId(), snapshot.serviceId(), snapshot.status(), "v2",
                    reencAccess.iv(), reencAccess.ciphertext(), reencRefresh.iv(), reencRefresh.ciphertext(),
                    snapshot.tokenType(), snapshot.scopes(), snapshot.accessTokenExpiresAt(),
                    snapshot.refreshTokenExpiresAt(), snapshot.lastErrorCode(), snapshot.version(),
                    java.time.Instant.now()
            ), 0L, "v1");
            assertThat(rotated).isTrue();
            assertThat(tokenVault.findToken(shopKey).orElseThrow().version()).isEqualTo(0L);

            // In-flight refresh must succeed its Tx 2 CAS (version 0 -> 1) and persist the newly rotated refresh token
            org.arrowcast.apilink.spi.CredentialProvider.ResolvedCredential resolved =
                    inFlight.get(5, java.util.concurrent.TimeUnit.SECONDS);
            assertThat(resolved.headerValue()).startsWith("Bearer access-refreshed-");
            assertThat(resolved.tokenVersion()).hasValue(1L);

            OAuthTokenRecord persisted = tokenVault.findToken(shopKey).orElseThrow();
            assertThat(persisted.version()).isEqualTo(1L);
            assertThat(persisted.keyId()).isEqualTo("v2");
            String persistedRefresh = new String(
                    tokenCipher.decrypt(
                            persisted.keyId(), persisted.refreshTokenIv(), persisted.refreshTokenCt(),
                            AesGcmKeyRingTokenCipher.refreshTokenAad("default", "shop")),
                    StandardCharsets.UTF_8
            );
            assertThat(persistedRefresh).startsWith("refresh-rotated-");
        } finally {
            mockUpstream.setTokenDelayMs(0);
            pool.shutdownNow();
        }
    }

    @Test
    void rejectsExpiredLaunchTicketAndEnforcesPerIpRateLimit() throws Exception {
        String launchPath = startFlow("shop");
        jdbcClient.sql("UPDATE oauth_pending_flows SET expires_at = now() - interval '10 seconds'").update();

        mockMvc.perform(get(launchPath).with(req -> {
                    req.setRemoteAddr("10.0.3.1");
                    return req;
                }))
                .andExpect(status().isForbidden());

        // Exhaust 10 req/min quota from a dedicated test IP
        for (int i = 0; i < 10; i++) {
            mockMvc.perform(get("/oauth/launch/nonexistent-" + i).with(req -> {
                        req.setRemoteAddr("10.0.9.99");
                        return req;
                    }))
                    .andExpect(status().isForbidden());
        }
        mockMvc.perform(get("/oauth/launch/nonexistent-overflow").with(req -> {
                    req.setRemoteAddr("10.0.9.99");
                    return req;
                }))
                .andExpect(status().isTooManyRequests())
                .andExpect(header().exists(HttpHeaders.RETRY_AFTER));
    }

    @Test
    void enforcesRuntimeVsAdminTokenSeparationAndBlocksMainPortActuator() throws Exception {
        // MCP token rejected on admin endpoint
        mockMvc.perform(post("/admin/oauth/shop/start")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + MCP_TOKEN))
                .andExpect(status().isUnauthorized())
                .andExpect(header().string(HttpHeaders.WWW_AUTHENTICATE, "Bearer"));

        // Admin token rejected on /mcp endpoint
        mockMvc.perform(post("/mcp")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + ADMIN_TOKEN)
                        .header(HttpHeaders.ACCEPT, MediaType.APPLICATION_JSON_VALUE + ", " + MediaType.TEXT_EVENT_STREAM_VALUE)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"jsonrpc\":\"2.0\",\"id\":\"1\",\"method\":\"tools/list\",\"params\":{}}"))
                .andExpect(status().isUnauthorized())
                .andExpect(header().string(HttpHeaders.WWW_AUTHENTICATE, "Bearer"));

        // /actuator/prometheus on main port 8080 must return 403 Forbidden
        mockMvc.perform(get("/actuator/prometheus"))
                .andExpect(status().isForbidden());
    }

    @Test
    void inspectsServicesAndOAuthStatusLifecycleAndUnlinksIdempotently() throws Exception {
        // 1. GET /admin/services requires admin token and returns sorted secret-free services
        mockMvc.perform(get("/admin/services")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + MCP_TOKEN))
                .andExpect(status().isUnauthorized());

        MvcResult servicesRes = mockMvc.perform(get("/admin/services")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + ADMIN_TOKEN)
                        .header("X-Correlation-Id", "it-admin-services-1"))
                .andExpect(status().isOk())
                .andExpect(header().string(HttpHeaders.CACHE_CONTROL, "no-store"))
                .andExpect(header().string("Referrer-Policy", "no-referrer"))
                .andExpect(header().string("X-Correlation-Id", "it-admin-services-1"))
                .andReturn();
        String servicesBody = servicesRes.getResponse().getContentAsString();
        assertThat(servicesBody)
                .doesNotContain("setup-shop-secret")
                .doesNotContain("inventory-static-secret-value")
                .doesNotContain("local-mock-commerce-oas30.yaml");
        JsonNode servicesJson = objectMapper.readTree(servicesBody);
        assertThat(servicesJson.get("oauthEnabled").booleanValue()).isTrue();
        assertThat(servicesJson.get("services")).hasSize(3);
        assertThat(servicesJson.get("services").get(0).get("serviceId").asString()).isEqualTo("inventory");
        assertThat(servicesJson.get("services").get(1).get("serviceId").asString()).isEqualTo("shop");
        assertThat(servicesJson.get("services").get(2).get("serviceId").asString()).isEqualTo("shop2");

        // 2. Seed an orphaned DB row (no longer configured) — must be omitted from GET /admin/oauth/status
        org.arrowcast.apilink.spi.TokenCipher.EncryptedPayload orphanEnc = tokenCipher.encrypt(
                "v2", "orphan-access".getBytes(StandardCharsets.UTF_8),
                AesGcmKeyRingTokenCipher.accessTokenAad("default", "orphan_svc"));
        tokenVault.upsertInitialToken(new OAuthTokenRecord(
                "default", "orphan_svc", OAuthTokenRecord.Status.ACTIVE, "v2",
                orphanEnc.iv(), orphanEnc.ciphertext(), null, null,
                "Bearer", "read", java.time.Instant.now().plusSeconds(3600), null, null, 0L,
                java.time.Instant.now()));

        // Initially shop and shop2 are UNLINKED; static-header 'inventory' and 'orphan_svc' are omitted
        MvcResult initialStatus = mockMvc.perform(get("/admin/oauth/status")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + ADMIN_TOKEN)
                        .header("X-Correlation-Id", "it-oauth-status-1"))
                .andExpect(status().isOk())
                .andExpect(header().string(HttpHeaders.CACHE_CONTROL, "no-store"))
                .andExpect(header().string("Referrer-Policy", "no-referrer"))
                .andExpect(header().string("X-Correlation-Id", "it-oauth-status-1"))
                .andReturn();
        JsonNode initialJson = objectMapper.readTree(initialStatus.getResponse().getContentAsString());
        assertThat(initialJson.get("ownerId").asString()).isEqualTo("default");
        assertThat(initialJson.get("activeKeyId").asString()).isEqualTo("v2");
        assertThat(initialJson.get("services")).hasSize(2);
        assertThat(initialJson.get("services").get(0).get("serviceId").asString()).isEqualTo("shop");
        assertThat(initialJson.get("services").get(0).get("status").asString()).isEqualTo("UNLINKED");
        assertThat(initialJson.get("services").get(1).get("serviceId").asString()).isEqualTo("shop2");
        assertThat(initialJson.get("services").get(1).get("status").asString()).isEqualTo("UNLINKED");

        // 3. Link shop via real browser OAuth flow -> ACTIVE with refresh token under active key v2
        String launchPath = startFlow("shop");
        MvcResult launch = mockMvc.perform(get(launchPath).with(req -> {
                    req.setRemoteAddr("10.0.4.1");
                    return req;
                }))
                .andExpect(status().isFound())
                .andReturn();
        Map<String, String> query = parseQuery(URI.create(launch.getResponse().getHeader(HttpHeaders.LOCATION)));
        Cookie shopCookie = new Cookie(
                OAuth2SetupController.BINDING_COOKIE_NAME,
                extractCookieValue(launch.getResponse().getHeader(HttpHeaders.SET_COOKIE)));
        mockMvc.perform(get("/oauth/shop/callback")
                        .queryParam("code", "auth-code-status-test")
                        .queryParam("state", query.get("state"))
                        .cookie(shopCookie)
                        .with(req -> {
                            req.setRemoteAddr("10.0.4.1");
                            return req;
                        }))
                .andExpect(status().isOk());

        // Seed shop2 under old key v1 without refresh token -> needsKeyRotation=true, hasRefreshToken=false
        org.arrowcast.apilink.spi.TokenCipher.EncryptedPayload shop2Enc = tokenCipher.encrypt(
                "v1", "shop2-legacy-access".getBytes(StandardCharsets.UTF_8),
                AesGcmKeyRingTokenCipher.accessTokenAad("default", "shop2"));
        tokenVault.upsertInitialToken(new OAuthTokenRecord(
                "default", "shop2", OAuthTokenRecord.Status.ACTIVE, "v1",
                shop2Enc.iv(), shop2Enc.ciphertext(), null, null,
                "Bearer", "orders.read", java.time.Instant.now().plusSeconds(3600), null, null, 0L,
                java.time.Instant.now()));

        MvcResult linkedStatus = mockMvc.perform(get("/admin/oauth/status")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + ADMIN_TOKEN))
                .andExpect(status().isOk())
                .andReturn();
        JsonNode linkedJson = objectMapper.readTree(linkedStatus.getResponse().getContentAsString());
        JsonNode shopStatus = linkedJson.get("services").get(0);
        assertThat(shopStatus.get("serviceId").asString()).isEqualTo("shop");
        assertThat(shopStatus.get("status").asString()).isEqualTo("ACTIVE");
        assertThat(shopStatus.get("keyId").asString()).isEqualTo("v2");
        assertThat(shopStatus.get("needsKeyRotation").booleanValue()).isFalse();
        assertThat(shopStatus.get("hasRefreshToken").booleanValue()).isTrue();
        assertThat(shopStatus.get("version").longValue()).isZero();

        JsonNode shop2Status = linkedJson.get("services").get(1);
        assertThat(shop2Status.get("serviceId").asString()).isEqualTo("shop2");
        assertThat(shop2Status.get("status").asString()).isEqualTo("ACTIVE");
        assertThat(shop2Status.get("keyId").asString()).isEqualTo("v1");
        assertThat(shop2Status.get("needsKeyRotation").booleanValue()).isTrue();
        assertThat(shop2Status.get("hasRefreshToken").booleanValue()).isFalse();

        // 4. Start an additional pending flow for shop, then DELETE /admin/oauth/shop
        startFlow("shop");
        MvcResult firstDelete = mockMvc.perform(delete("/admin/oauth/shop")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + ADMIN_TOKEN)
                        .header("X-Correlation-Id", "it-oauth-unlink-1"))
                .andExpect(status().isOk())
                .andExpect(header().string(HttpHeaders.CACHE_CONTROL, "no-store"))
                .andExpect(header().string("Referrer-Policy", "no-referrer"))
                .andExpect(header().string("X-Correlation-Id", "it-oauth-unlink-1"))
                .andReturn();
        JsonNode firstDeleteJson = objectMapper.readTree(firstDelete.getResponse().getContentAsString());
        assertThat(firstDeleteJson.get("serviceId").asString()).isEqualTo("shop");
        assertThat(firstDeleteJson.get("ownerId").asString()).isEqualTo("default");
        assertThat(firstDeleteJson.get("unlinked").booleanValue()).isTrue();
        assertThat(firstDeleteJson.get("tokensDeleted").intValue()).isEqualTo(1);
        assertThat(firstDeleteJson.get("pendingFlowsDeleted").intValue()).isEqualTo(1);
        assertThat(firstDeleteJson.get("upstreamRevoked").booleanValue()).isFalse();

        // Repeat DELETE is idempotent
        MvcResult repeatDelete = mockMvc.perform(delete("/admin/oauth/shop")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + ADMIN_TOKEN))
                .andExpect(status().isOk())
                .andReturn();
        JsonNode repeatDeleteJson = objectMapper.readTree(repeatDelete.getResponse().getContentAsString());
        assertThat(repeatDeleteJson.get("unlinked").booleanValue()).isFalse();
        assertThat(repeatDeleteJson.get("tokensDeleted").intValue()).isZero();
        assertThat(repeatDeleteJson.get("pendingFlowsDeleted").intValue()).isZero();
        assertThat(repeatDeleteJson.get("upstreamRevoked").booleanValue()).isFalse();

        // Unknown service -> 404; static-header service -> 400
        mockMvc.perform(delete("/admin/oauth/unknown-svc")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + ADMIN_TOKEN))
                .andExpect(status().isNotFound())
                .andExpect(header().string(HttpHeaders.CACHE_CONTROL, "no-store"));
        mockMvc.perform(delete("/admin/oauth/inventory")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + ADMIN_TOKEN))
                .andExpect(status().isBadRequest())
                .andExpect(header().string(HttpHeaders.CACHE_CONTROL, "no-store"));

        // 5. Status shows shop is UNLINKED again, and MCP tool call fails closed with REAUTH_REQUIRED
        MvcResult afterDeleteStatus = mockMvc.perform(get("/admin/oauth/status")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + ADMIN_TOKEN))
                .andExpect(status().isOk())
                .andReturn();
        JsonNode afterDeleteJson = objectMapper.readTree(afterDeleteStatus.getResponse().getContentAsString());
        assertThat(afterDeleteJson.get("services").get(0).get("serviceId").asString()).isEqualTo("shop");
        assertThat(afterDeleteJson.get("services").get(0).get("status").asString()).isEqualTo("UNLINKED");

        MvcResult mcpAfterUnlink = mockMvc.perform(post("/mcp")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + MCP_TOKEN)
                        .header(HttpHeaders.ACCEPT, MediaType.APPLICATION_JSON_VALUE + ", " + MediaType.TEXT_EVENT_STREAM_VALUE)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"jsonrpc":"2.0","id":"after-unlink-1","method":"tools/call","params":{"name":"shop__listOrders","arguments":{}}}
                                """))
                .andExpect(status().isOk())
                .andReturn();
        assertThat(mcpAfterUnlink.getResponse().getContentAsString()).contains("REAUTH_REQUIRED");
    }

    private String startFlow(String serviceId) throws Exception {
        MvcResult result = mockMvc.perform(post("/admin/oauth/" + serviceId + "/start")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + ADMIN_TOKEN))
                .andExpect(status().isOk())
                .andExpect(header().string(HttpHeaders.CACHE_CONTROL, "no-store"))
                .andReturn();
        JsonNode json = objectMapper.readTree(result.getResponse().getContentAsString());
        URI launchUri = URI.create(json.get("launchUrl").asString());
        return launchUri.getPath();
    }

    private static Map<String, String> parseQuery(URI uri) {
        Map<String, String> result = new LinkedHashMap<>();
        String query = uri.getRawQuery();
        if (query == null) {
            return result;
        }
        for (String pair : query.split("&")) {
            int eq = pair.indexOf('=');
            if (eq > 0) {
                result.put(
                        URLDecoder.decode(pair.substring(0, eq), StandardCharsets.UTF_8),
                        URLDecoder.decode(pair.substring(eq + 1), StandardCharsets.UTF_8)
                );
            }
        }
        return result;
    }

    private static String extractCookieValue(String setCookieHeader) {
        String prefix = OAuth2SetupController.BINDING_COOKIE_NAME + "=";
        int start = setCookieHeader.indexOf(prefix);
        assertThat(start).isGreaterThanOrEqualTo(0);
        int end = setCookieHeader.indexOf(';', start);
        return end < 0
                ? setCookieHeader.substring(start + prefix.length())
                : setCookieHeader.substring(start + prefix.length(), end);
    }
}
