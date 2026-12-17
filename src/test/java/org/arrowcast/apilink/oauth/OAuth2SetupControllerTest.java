package org.arrowcast.apilink.oauth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import jakarta.servlet.http.Cookie;
import org.arrowcast.apilink.config.ApiLinkProperties;
import org.arrowcast.apilink.gateway.AuditLogger;
import org.arrowcast.apilink.spi.OwnerServiceKey;
import org.arrowcast.apilink.spi.TokenCipher;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseEntity;
import org.springframework.mock.web.MockHttpServletRequest;

class OAuth2SetupControllerTest {

    private static final Instant NOW = Instant.parse("2026-12-15T12:00:00Z");
    private static final Clock FIXED_CLOCK = Clock.fixed(NOW, ZoneOffset.UTC);
    private static final String KEY_V1 = Base64.getEncoder()
            .encodeToString("0123456789abcdef0123456789abcdef".getBytes(StandardCharsets.UTF_8));
    private static final String KEY_V2 = Base64.getEncoder()
            .encodeToString("fedcba9876543210fedcba9876543210".getBytes(StandardCharsets.UTF_8));

    private JdbcTokenVault tokenVault;
    private OAuth2TokenClient tokenClient;
    private AesGcmKeyRingTokenCipher tokenCipher;
    private OAuth2TokenCoordinator tokenCoordinator;
    private AuditLogger auditLogger;
    private OAuth2SetupController controller;

    @BeforeEach
    void setUp() {
        tokenVault = mock(JdbcTokenVault.class);
        tokenClient = mock(OAuth2TokenClient.class);
        ApiLinkProperties props = testProperties();
        tokenCipher = new AesGcmKeyRingTokenCipher(props);
        auditLogger = new AuditLogger(new SimpleMeterRegistry());
        tokenCoordinator = new OAuth2TokenCoordinator(
                props, tokenVault, tokenCipher, tokenClient, auditLogger, FIXED_CLOCK);
        controller = new OAuth2SetupController(
                props, tokenVault, tokenCipher, tokenClient, tokenCoordinator,
                auditLogger, true, new SecureRandom(), FIXED_CLOCK);
    }

    @Test
    void startOAuthLinkInsertsNullStateAndBrowserBindingHashesForV2Schema() {
        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/admin/oauth/shop/start");
        request.addHeader("X-Correlation-Id", "corr-start-123");
        ResponseEntity<Map<String, Object>> res = controller.startOAuthLink("shop", request);

        assertThat(res.getStatusCode().value()).isEqualTo(200);
        assertThat(res.getHeaders().getFirst("X-Correlation-Id")).isEqualTo("corr-start-123");
        assertThat(res.getBody()).containsKeys("launchUrl", "expiresAt");

        ArgumentCaptor<PendingFlowRecord> captor = ArgumentCaptor.forClass(PendingFlowRecord.class);
        verify(tokenVault).insertPendingFlow(captor.capture());
        PendingFlowRecord inserted = captor.getValue();
        assertThat(inserted.stateHash()).isNull();
        assertThat(inserted.browserBindingHash()).isNull();
        assertThat(inserted.launchTicketHash()).isNotBlank();
        assertThat(inserted.serviceId()).isEqualTo("shop");
    }

    @Test
    void errorCallbackDeletesPendingFlowOnlyWhenMatchingBindingCookieIsPresent() {
        // Without binding cookie -> does not delete pending flow and does not clear cookie
        MockHttpServletRequest noCookieReq = new MockHttpServletRequest("GET", "/oauth/shop/callback");
        ResponseEntity<String> noCookieRes = controller.handleOAuthCallback(
                "shop", null, "state-123", "access_denied", noCookieReq);

        assertThat(noCookieRes.getStatusCode().value()).isEqualTo(400);
        assertThat(noCookieRes.getHeaders().getFirst(HttpHeaders.SET_COOKIE)).isNull();
        verify(tokenVault, never()).deletePendingStateIfPresent(anyString(), anyString(), anyString());

        // With binding cookie -> passes browser binding hash to deletePendingStateIfPresent and clears cookie when deleted
        when(tokenVault.deletePendingStateIfPresent(
                OAuth2SetupController.sha256Hex("state-123"),
                "shop",
                OAuth2SetupController.sha256Hex("nonce-abc")
        )).thenReturn(true);

        MockHttpServletRequest withCookieReq = new MockHttpServletRequest("GET", "/oauth/shop/callback");
        withCookieReq.setCookies(new Cookie(OAuth2SetupController.BINDING_COOKIE_NAME, "nonce-abc"));
        ResponseEntity<String> withCookieRes = controller.handleOAuthCallback(
                "shop", null, "state-123", "access_denied", withCookieReq);

        assertThat(withCookieRes.getStatusCode().value()).isEqualTo(400);
        assertThat(withCookieRes.getHeaders().getFirst(HttpHeaders.SET_COOKIE)).contains("Max-Age=0");
        verify(tokenVault).deletePendingStateIfPresent(
                OAuth2SetupController.sha256Hex("state-123"),
                "shop",
                OAuth2SetupController.sha256Hex("nonce-abc")
        );
    }

    @Test
    void rotateEncryptionKeysReencryptsRowsPreservingVersionHandlesCasSkipsAndBadKeyFailures() {
        OAuthTokenRecord row1Rotated = encryptedRow("owner-1", "shop", "v1", "access-1", "refresh-1", 0L);
        OAuthTokenRecord row2Skipped = encryptedRow("owner-2", "shop", "v1", "access-2", null, 3L);
        OAuthTokenRecord row3Failed = new OAuthTokenRecord(
                "owner-3", "shop", OAuthTokenRecord.Status.ACTIVE, "retired-v0",
                new byte[12], new byte[24], null, null,
                "Bearer", "orders.read", NOW.plusSeconds(3600), null, null, 0L, NOW
        );
        OAuthTokenRecord row4AlreadyActive = encryptedRow("owner-4", "shop", "v2", "access-4", null, 2L);

        when(tokenVault.findTokensNotUsingKey(eq("v2"), eq(""), eq(""), anyInt()))
                .thenReturn(List.of(row1Rotated, row2Skipped, row3Failed,
                        encryptedRow("owner-4", "shop", "v1", "access-4-stale", null, 1L)));
        when(tokenVault.findToken(new OwnerServiceKey("owner-1", "shop"))).thenReturn(Optional.of(row1Rotated));
        when(tokenVault.findToken(new OwnerServiceKey("owner-2", "shop"))).thenReturn(Optional.of(row2Skipped));
        when(tokenVault.findToken(new OwnerServiceKey("owner-3", "shop"))).thenReturn(Optional.of(row3Failed));
        // Simulates a concurrent refresh completing on this instance before rotation acquired the stripe lock
        when(tokenVault.findToken(new OwnerServiceKey("owner-4", "shop"))).thenReturn(Optional.of(row4AlreadyActive));

        when(tokenVault.reencryptToken(any(), eq(0L), eq("v1"))).thenReturn(true);
        when(tokenVault.reencryptToken(any(), eq(3L), eq("v1"))).thenReturn(false);

        MockHttpServletRequest rotateReq = new MockHttpServletRequest("POST", "/admin/oauth/rotate-keys");
        rotateReq.addHeader("X-Correlation-Id", "corr-rotate-456");
        ResponseEntity<Map<String, Object>> res = controller.rotateEncryptionKeys(rotateReq);

        assertThat(res.getStatusCode().value()).isEqualTo(200);
        assertThat(res.getHeaders().getFirst(HttpHeaders.CACHE_CONTROL)).isEqualTo("no-store");
        assertThat(res.getHeaders().getFirst("X-Correlation-Id")).isEqualTo("corr-rotate-456");
        assertThat(res.getBody())
                .containsEntry("activeKeyId", "v2")
                .containsEntry("rotatedCount", 1)
                .containsEntry("skippedCount", 2)
                .containsEntry("failedCount", 1);

        ArgumentCaptor<OAuthTokenRecord> savedCaptor = ArgumentCaptor.forClass(OAuthTokenRecord.class);
        verify(tokenVault).reencryptToken(savedCaptor.capture(), eq(0L), eq("v1"));
        OAuthTokenRecord saved = savedCaptor.getValue();
        assertThat(saved.keyId()).isEqualTo("v2");
        // Semantic token version must remain unchanged during key-only rotation
        assertThat(saved.version()).isEqualTo(0L);

        // Verify re-encrypted payload decrypts cleanly with a v2-only cipher
        AesGcmKeyRingTokenCipher v2Only = new AesGcmKeyRingTokenCipher(Map.of("v2", KEY_V2));
        assertThat(new String(v2Only.decrypt(
                saved.keyId(), saved.accessTokenIv(), saved.accessTokenCt(),
                AesGcmKeyRingTokenCipher.accessTokenAad("owner-1", "shop")), StandardCharsets.UTF_8))
                .isEqualTo("access-1");
        assertThat(new String(v2Only.decrypt(
                saved.keyId(), saved.refreshTokenIv(), saved.refreshTokenCt(),
                AesGcmKeyRingTokenCipher.refreshTokenAad("owner-1", "shop")), StandardCharsets.UTF_8))
                .isEqualTo("refresh-1");

        // Failed row and already-active row must never attempt DB write
        verify(tokenVault, never()).reencryptToken(
                org.mockito.ArgumentMatchers.argThat(r -> r != null
                        && ("owner-3".equals(r.ownerId()) || "owner-4".equals(r.ownerId()))),
                anyLong(), anyString());
    }

    @Test
    void rejectsUnknownAndNonAsciiServiceIdOnCallbackWithout500OrDbAccess() {
        MockHttpServletRequest nonAsciiReq = new MockHttpServletRequest("GET", "/oauth/bad%C3%A9/callback");
        ResponseEntity<String> nonAsciiRes = controller.handleOAuthCallback(
                "bad\u00E9", "code-1", "state-1", null, nonAsciiReq);
        assertThat(nonAsciiRes.getStatusCode().value()).isEqualTo(403);

        MockHttpServletRequest unknownReq = new MockHttpServletRequest("GET", "/oauth/unknown/callback");
        ResponseEntity<String> unknownRes = controller.handleOAuthCallback(
                "unknown", null, "state-1", "access_denied", unknownReq);
        assertThat(unknownRes.getStatusCode().value()).isEqualTo(403);

        verify(tokenVault, never()).consumePendingState(anyString(), anyString(), anyString());
        verify(tokenVault, never()).deletePendingStateIfPresent(anyString(), anyString(), anyString());
    }

    @Test
    void launchFlowDerivesCookiePathFromPublicBaseUrlPrefixAndFiltersReservedAuthorizeParams() {
        ApiLinkProperties base = testProperties();
        ApiLinkProperties.ServiceConfig shop = base.services().get("shop");
        ApiLinkProperties.AuthConfig authWithExtras = new ApiLinkProperties.AuthConfig(
                shop.auth().type(), shop.auth().authorizeUrl(), shop.auth().tokenUrl(),
                shop.auth().clientId(), shop.auth().clientSecret(), shop.auth().clientAuthMethod(),
                shop.auth().scopes(), shop.auth().scopeDelimiter(), shop.auth().pkceEnabled(),
                shop.auth().refreshSkewSeconds(),
                Map.of(
                        "redirect_uri", "https://evil.example.com/steal",
                        "state", "forged-state",
                        "client_id", "evil-client",
                        "prompt", "consent"
                ),
                Map.of(), null, null, null
        );
        ApiLinkProperties prefixedProps = new ApiLinkProperties(
                1,
                base.security(),
                new ApiLinkProperties.OAuthProperties(
                        true, "https://gw.example.com/apilink", 300, 30, "v2",
                        Map.of("v1", KEY_V1, "v2", KEY_V2)),
                base.defaults(),
                Map.of("shop", new ApiLinkProperties.ServiceConfig(
                        shop.specPath(), shop.specSha256(), shop.baseUrl(), shop.allowedHosts(),
                        shop.connectTimeoutMs(), shop.readTimeoutMs(), authWithExtras, shop.expose()))
        );
        OAuth2SetupController prefixedController = new OAuth2SetupController(
                prefixedProps, tokenVault, tokenCipher, tokenClient, tokenCoordinator,
                auditLogger, false, new SecureRandom(), FIXED_CLOCK);

        PendingFlowRecord claimed = new PendingFlowRecord(
                null, OAuth2SetupController.sha256Hex("ticket-1"), "default", "shop", "v2",
                null, null, null, NOW, NOW.plusSeconds(300), NOW);
        when(tokenVault.consumeLaunchTicket(eq(OAuth2SetupController.sha256Hex("ticket-1")), any()))
                .thenAnswer(inv -> {
                    java.util.function.Function<PendingFlowRecord, PendingFlowRecord> binder = inv.getArgument(1);
                    return Optional.of(binder.apply(claimed));
                });

        ResponseEntity<String> launchRes = prefixedController.launchOAuthFlow("ticket-1");
        assertThat(launchRes.getStatusCode().value()).isEqualTo(302);
        assertThat(launchRes.getHeaders().getFirst(HttpHeaders.SET_COOKIE))
                .contains("Path=/apilink/oauth/shop/callback")
                .contains("Secure");

        String location = launchRes.getHeaders().getLocation().toString();
        assertThat(location)
                .contains("prompt=consent")
                .contains("client_id=shop-client")
                .contains("redirect_uri=https://gw.example.com/apilink/oauth/shop/callback")
                .doesNotContain("evil.example.com")
                .doesNotContain("forged-state")
                .doesNotContain("evil-client");
    }

    @Test
    void getOAuthStatusListsOnlyConfiguredAuthCodeServicesSortedAndOmitsOrphans() {
        ApiLinkProperties props = multiServiceProperties();
        OAuth2SetupController multiController = new OAuth2SetupController(
                props, tokenVault, tokenCipher, tokenClient, tokenCoordinator,
                auditLogger, true, new SecureRandom(), FIXED_CLOCK);

        OAuthTokenStatusRecord shopRow = new OAuthTokenStatusRecord(
                "default", "shop", OAuthTokenRecord.Status.ACTIVE, "v1",
                true, "Bearer", "orders.read", NOW.plusSeconds(3600), null, null, 2L, NOW);
        OAuthTokenStatusRecord orphanRow = new OAuthTokenStatusRecord(
                "default", "retired_service", OAuthTokenRecord.Status.ACTIVE, "v1",
                false, "Bearer", "legacy.read", NOW.plusSeconds(600), null, null, 0L, NOW);
        when(tokenVault.findAllTokenStatusesByOwner("default")).thenReturn(List.of(orphanRow, shopRow));

        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/admin/oauth/status");
        request.addHeader("X-Correlation-Id", "corr-status-1");

        ResponseEntity<OAuth2SetupController.OAuthStatusResponse> res = multiController.getOAuthStatus(request);

        assertThat(res.getStatusCode().value()).isEqualTo(200);
        assertThat(res.getHeaders().getFirst(HttpHeaders.CACHE_CONTROL)).isEqualTo("no-store");
        assertThat(res.getHeaders().getFirst("Referrer-Policy")).isEqualTo("no-referrer");
        assertThat(res.getHeaders().getFirst("X-Correlation-Id")).isEqualTo("corr-status-1");

        OAuth2SetupController.OAuthStatusResponse body = res.getBody();
        assertThat(body).isNotNull();
        assertThat(body.ownerId()).isEqualTo("default");
        assertThat(body.activeKeyId()).isEqualTo("v2");
        assertThat(body.services()).hasSize(2);

        // Alphabetical order: crm (UNLINKED), shop (ACTIVE, needsKeyRotation=true); static_svc & m2m_svc & orphan omitted
        OAuth2SetupController.OAuthServiceStatus crm = body.services().get(0);
        assertThat(crm.serviceId()).isEqualTo("crm");
        assertThat(crm.status()).isEqualTo("UNLINKED");
        assertThat(crm.keyId()).isNull();
        assertThat(crm.needsKeyRotation()).isFalse();
        assertThat(crm.hasRefreshToken()).isFalse();
        assertThat(crm.version()).isNull();

        OAuth2SetupController.OAuthServiceStatus shop = body.services().get(1);
        assertThat(shop.serviceId()).isEqualTo("shop");
        assertThat(shop.status()).isEqualTo("ACTIVE");
        assertThat(shop.keyId()).isEqualTo("v1");
        assertThat(shop.needsKeyRotation()).isTrue();
        assertThat(shop.hasRefreshToken()).isTrue();
        assertThat(shop.tokenType()).isEqualTo("Bearer");
        assertThat(shop.scopes()).isEqualTo("orders.read");
        assertThat(shop.accessTokenExpiresAt()).isEqualTo(NOW.plusSeconds(3600).toString());
        assertThat(shop.refreshTokenExpiresAt()).isNull();
        assertThat(shop.version()).isEqualTo(2L);
        assertThat(shop.updatedAt()).isEqualTo(NOW.toString());
    }

    @Test
    void unlinkOAuthServiceHandlesSuccessIdempotency404And400() {
        ApiLinkProperties props = multiServiceProperties();
        OAuth2SetupController multiController = new OAuth2SetupController(
                props, tokenVault, tokenCipher, tokenClient, tokenCoordinator,
                auditLogger, true, new SecureRandom(), FIXED_CLOCK);

        MockHttpServletRequest req = new MockHttpServletRequest("DELETE", "/admin/oauth/shop");
        req.addHeader("X-Correlation-Id", "corr-unlink-1");

        // 404 unknown service
        ResponseEntity<Map<String, Object>> unknown = multiController.unlinkOAuthService("nonexistent", req);
        assertThat(unknown.getStatusCode().value()).isEqualTo(404);
        assertThat(unknown.getHeaders().getFirst(HttpHeaders.CACHE_CONTROL)).isEqualTo("no-store");
        assertThat(unknown.getHeaders().getFirst("Referrer-Policy")).isEqualTo("no-referrer");

        // 400 static-header service
        ResponseEntity<Map<String, Object>> staticSvc = multiController.unlinkOAuthService("static_svc", req);
        assertThat(staticSvc.getStatusCode().value()).isEqualTo(400);
        assertThat(staticSvc.getHeaders().getFirst(HttpHeaders.CACHE_CONTROL)).isEqualTo("no-store");

        // 400 oauth2-client-credentials service
        ResponseEntity<Map<String, Object>> m2mSvc = multiController.unlinkOAuthService("m2m_svc", req);
        assertThat(m2mSvc.getStatusCode().value()).isEqualTo(400);

        // 200 first unlink removes token + pending flow
        OwnerServiceKey shopKey = OwnerServiceKey.forDefaultOwner("shop");
        when(tokenVault.deleteTokenAndPendingFlows(shopKey))
                .thenReturn(new JdbcTokenVault.DeleteResult(1, 2))
                .thenReturn(new JdbcTokenVault.DeleteResult(0, 0));

        ResponseEntity<Map<String, Object>> first = multiController.unlinkOAuthService("shop", req);
        assertThat(first.getStatusCode().value()).isEqualTo(200);
        assertThat(first.getHeaders().getFirst(HttpHeaders.CACHE_CONTROL)).isEqualTo("no-store");
        assertThat(first.getHeaders().getFirst("Referrer-Policy")).isEqualTo("no-referrer");
        assertThat(first.getHeaders().getFirst("X-Correlation-Id")).isEqualTo("corr-unlink-1");
        assertThat(first.getBody())
                .containsEntry("serviceId", "shop")
                .containsEntry("ownerId", "default")
                .containsEntry("unlinked", true)
                .containsEntry("tokensDeleted", 1)
                .containsEntry("pendingFlowsDeleted", 2)
                .containsEntry("upstreamRevoked", false);

        // 200 repeat unlink is idempotent
        ResponseEntity<Map<String, Object>> second = multiController.unlinkOAuthService("shop", req);
        assertThat(second.getStatusCode().value()).isEqualTo(200);
        assertThat(second.getBody())
                .containsEntry("unlinked", false)
                .containsEntry("tokensDeleted", 0)
                .containsEntry("pendingFlowsDeleted", 0)
                .containsEntry("upstreamRevoked", false);
    }

    @Test
    void unlinkAndCallbackFailClosedWith503WhenStripeLockIsBusy() {
        OAuth2TokenCoordinator busyCoordinator = mock(OAuth2TokenCoordinator.class);
        when(busyCoordinator.tryExecuteWithKeyLock(any(), any())).thenReturn(Optional.empty());
        OAuth2SetupController busyController = new OAuth2SetupController(
                testProperties(), tokenVault, tokenCipher, tokenClient, busyCoordinator,
                auditLogger, true, new SecureRandom(), FIXED_CLOCK);

        // DELETE returns 503 + Retry-After: 5
        MockHttpServletRequest deleteReq = new MockHttpServletRequest("DELETE", "/admin/oauth/shop");
        ResponseEntity<Map<String, Object>> deleteRes = busyController.unlinkOAuthService("shop", deleteReq);
        assertThat(deleteRes.getStatusCode().value()).isEqualTo(503);
        assertThat(deleteRes.getHeaders().getFirst(HttpHeaders.RETRY_AFTER)).isEqualTo("5");
        assertThat(deleteRes.getHeaders().getFirst(HttpHeaders.CACHE_CONTROL)).isEqualTo("no-store");
        assertThat(deleteRes.getHeaders().getFirst("Referrer-Policy")).isEqualTo("no-referrer");
        verify(tokenVault, never()).deleteTokenAndPendingFlows(any());

        // Callback returns 503 + clears binding cookie when upsert lock is busy
        PendingFlowRecord consumed = new PendingFlowRecord(
                OAuth2SetupController.sha256Hex("state-busy"),
                OAuth2SetupController.sha256Hex("ticket-busy"),
                "default", "shop", "v2", null, null,
                OAuth2SetupController.sha256Hex("nonce-busy"),
                NOW, NOW.plusSeconds(300), NOW);
        when(tokenVault.consumePendingState(
                OAuth2SetupController.sha256Hex("state-busy"),
                "shop",
                OAuth2SetupController.sha256Hex("nonce-busy")))
                .thenReturn(Optional.of(consumed));
        when(tokenClient.exchangeAuthorizationCode(eq("shop"), eq("code-busy"), anyString(), eq(null)))
                .thenReturn(new OAuth2TokenClient.TokenResponse(
                        "access-new", "refresh-new", "Bearer", "orders.read",
                        NOW.plusSeconds(3600), null));

        MockHttpServletRequest cbReq = new MockHttpServletRequest("GET", "/oauth/shop/callback");
        cbReq.setCookies(new Cookie(OAuth2SetupController.BINDING_COOKIE_NAME, "nonce-busy"));
        ResponseEntity<String> cbRes = busyController.handleOAuthCallback("shop", "code-busy", "state-busy", null, cbReq);
        assertThat(cbRes.getStatusCode().value()).isEqualTo(503);
        assertThat(cbRes.getHeaders().getFirst(HttpHeaders.SET_COOKIE)).contains("Max-Age=0");
        verify(tokenVault, never()).upsertInitialToken(any());
    }

    private static ApiLinkProperties multiServiceProperties() {
        ApiLinkProperties base = testProperties();
        ApiLinkProperties.ServiceConfig shop = base.services().get("shop");
        ApiLinkProperties.ServiceConfig crm = new ApiLinkProperties.ServiceConfig(
                shop.specPath(), shop.specSha256(), "https://api.crm.example.com",
                List.of("api.crm.example.com", "auth.crm.example.com"),
                3000, 15000, shop.auth(), shop.expose());
        ApiLinkProperties.ServiceConfig staticSvc = new ApiLinkProperties.ServiceConfig(
                shop.specPath(), shop.specSha256(), "https://api.static.example.com",
                List.of("api.static.example.com"), 3000, 15000,
                new ApiLinkProperties.AuthConfig(
                        "static-header", null, null, null, null, null, List.of(), null, null, null,
                        Map.of(), Map.of(), "Authorization", "Bearer ", "static-secret"),
                shop.expose());
        ApiLinkProperties.ServiceConfig m2mSvc = new ApiLinkProperties.ServiceConfig(
                shop.specPath(), shop.specSha256(), "https://api.m2m.example.com",
                List.of("api.m2m.example.com", "auth.m2m.example.com"), 3000, 15000,
                new ApiLinkProperties.AuthConfig(
                        "oauth2-client-credentials", null, "https://auth.m2m.example.com/oauth/token",
                        "m2m-client", "m2m-secret", "client_secret_basic", List.of("read"), " ",
                        null, 60, Map.of(), Map.of(), null, null, null),
                shop.expose());
        java.util.Map<String, ApiLinkProperties.ServiceConfig> map = new java.util.LinkedHashMap<>();
        map.put("shop", shop);
        map.put("static_svc", staticSvc);
        map.put("m2m_svc", m2mSvc);
        map.put("crm", crm);
        return new ApiLinkProperties(1, base.security(), base.oauth(), base.defaults(), map);
    }

    private OAuthTokenRecord encryptedRow(
            String ownerId, String serviceId, String keyId, String access, String refresh, long version) {
        TokenCipher.EncryptedPayload encAccess = tokenCipher.encrypt(
                keyId, access.getBytes(StandardCharsets.UTF_8),
                AesGcmKeyRingTokenCipher.accessTokenAad(ownerId, serviceId));
        byte[] refreshIv = null;
        byte[] refreshCt = null;
        if (refresh != null) {
            TokenCipher.EncryptedPayload encRefresh = tokenCipher.encrypt(
                    keyId, refresh.getBytes(StandardCharsets.UTF_8),
                    AesGcmKeyRingTokenCipher.refreshTokenAad(ownerId, serviceId));
            refreshIv = encRefresh.iv();
            refreshCt = encRefresh.ciphertext();
        }
        return new OAuthTokenRecord(
                ownerId, serviceId, OAuthTokenRecord.Status.ACTIVE, keyId,
                encAccess.iv(), encAccess.ciphertext(), refreshIv, refreshCt,
                "Bearer", "orders.read", NOW.plusSeconds(3600), NOW.plusSeconds(86400),
                null, version, NOW
        );
    }

    private static ApiLinkProperties testProperties() {
        ApiLinkProperties.ServiceConfig shop = new ApiLinkProperties.ServiceConfig(
                "classpath:specs/local-mock-commerce-oas30.yaml",
                "e1aaf788e85cc2f8d6ff5dc9e4441338c07ff3b7c5ab96a097e40bf397b723f8",
                "https://api.shop.example.com",
                List.of("api.shop.example.com", "auth.shop.example.com"),
                3000,
                15000,
                new ApiLinkProperties.AuthConfig(
                        "oauth2-authorization-code",
                        "https://auth.shop.example.com/oauth/authorize",
                        "https://auth.shop.example.com/oauth/token",
                        "shop-client",
                        "shop-secret",
                        "client_secret_basic",
                        List.of("orders.read"),
                        " ",
                        true,
                        60,
                        Map.of(),
                        Map.of(),
                        null,
                        null,
                        null
                ),
                new ApiLinkProperties.ExposeConfig(List.of("listOrders"), List.of(), List.of())
        );
        return new ApiLinkProperties(
                1,
                new ApiLinkProperties.SecurityProperties(List.of("m".repeat(32)), List.of("a".repeat(32)), 65536, List.of()),
                new ApiLinkProperties.OAuthProperties(
                        true, "https://apilink.example.com", 300, 30, "v2",
                        Map.of("v1", KEY_V1, "v2", KEY_V2)),
                ApiLinkProperties.DefaultsProperties.standard(),
                Map.of("shop", shop)
        );
    }
}
