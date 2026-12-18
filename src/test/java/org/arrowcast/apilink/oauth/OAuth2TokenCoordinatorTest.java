package org.arrowcast.apilink.oauth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.locks.ReentrantLock;

import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import jakarta.servlet.FilterChain;
import org.arrowcast.apilink.config.ApiLinkProperties;
import org.arrowcast.apilink.gateway.AuditLogger;
import org.arrowcast.apilink.spi.ApiLinkException;
import org.arrowcast.apilink.spi.CredentialProvider;
import org.arrowcast.apilink.spi.OwnerServiceKey;
import org.arrowcast.apilink.spi.TokenCipher;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

class OAuth2TokenCoordinatorTest {

    private static final Instant NOW = Instant.parse("2026-12-15T12:00:00Z");
    private static final Clock FIXED_CLOCK = Clock.fixed(NOW, ZoneOffset.UTC);
    private static final String AES_KEY_V1 = Base64.getEncoder()
            .encodeToString("0123456789abcdef0123456789abcdef".getBytes(StandardCharsets.UTF_8));
    private static final OwnerServiceKey SHOP_KEY = OwnerServiceKey.forDefaultOwner("shop");

    private JdbcTokenVault tokenVault;
    private OAuth2TokenClient tokenClient;
    private AesGcmKeyRingTokenCipher tokenCipher;
    private SimpleMeterRegistry meterRegistry;
    private AuditLogger auditLogger;
    private OAuth2TokenCoordinator coordinator;

    @BeforeEach
    void setUp() {
        tokenVault = mock(JdbcTokenVault.class);
        tokenClient = mock(OAuth2TokenClient.class);
        ApiLinkProperties props = testProperties();
        tokenCipher = new AesGcmKeyRingTokenCipher(props);
        meterRegistry = new SimpleMeterRegistry();
        auditLogger = new AuditLogger(meterRegistry);
        coordinator = new OAuth2TokenCoordinator(props, tokenVault, tokenCipher, tokenClient, auditLogger, FIXED_CLOCK);
        when(tokenVault.tryClaimRefreshLease(any(), anyLong(), anyString(), anyLong(), anyBoolean())).thenReturn(true);
    }

    @Test
    void doesNotClobberConcurrentlyRotatedTokenWhenInvalidGrantHitsStaleVersion() {
        OAuthTokenRecord staleExpired = tokenRecord("old-access", "old-refresh", NOW.minusSeconds(30), 0L);
        OAuthTokenRecord freshRotated = tokenRecord("new-access-v1", "new-refresh-v1", NOW.plusSeconds(3600), 1L);

        // 1. Hot read sees stale v0; 2. Under lock Tx 1 sees stale v0; 3. Post-CAS-miss re-read sees fresh v1
        when(tokenVault.findToken(SHOP_KEY))
                .thenReturn(Optional.of(staleExpired))
                .thenReturn(Optional.of(staleExpired))
                .thenReturn(Optional.of(freshRotated));
        when(tokenClient.refreshAccessToken("shop", "old-refresh"))
                .thenThrow(OAuth2TokenClient.TokenExchangeException.permanentReauth("invalid_grant"));
        // Another instance already bumped version 0 -> 1, so CAS returns false
        when(tokenVault.markReauthRequired(SHOP_KEY, "invalid_grant", 0L)).thenReturn(false);

        CredentialProvider.ResolvedCredential resolved = coordinator.resolve(SHOP_KEY);

        assertThat(resolved.headerValue()).isEqualTo("Bearer new-access-v1");
        assertThat(resolved.tokenVersion()).hasValue(1L);
        verify(tokenVault).markReauthRequired(SHOP_KEY, "invalid_grant", 0L);
        assertThat(meterRegistry.find(AuditLogger.METRIC_OAUTH_REAUTH_REQUIRED).counter()).isNull();
    }

    @Test
    void doesNotClobberConcurrentlyRotatedTokenWhenMissingRefreshTokenHitsStaleVersion() {
        OAuthTokenRecord staleWithoutRefresh = tokenRecord("old-access", null, NOW.minusSeconds(30), 0L);
        OAuthTokenRecord freshRotated = tokenRecord("relinked-access", "relinked-refresh", NOW.plusSeconds(3600), 1L);

        when(tokenVault.findToken(SHOP_KEY))
                .thenReturn(Optional.of(staleWithoutRefresh))
                .thenReturn(Optional.of(staleWithoutRefresh))
                .thenReturn(Optional.of(freshRotated));
        when(tokenVault.markReauthRequired(SHOP_KEY, "missing_refresh_token", 0L)).thenReturn(false);

        CredentialProvider.ResolvedCredential resolved = coordinator.resolve(SHOP_KEY);

        assertThat(resolved.headerValue()).isEqualTo("Bearer relinked-access");
        assertThat(resolved.tokenVersion()).hasValue(1L);
        assertThat(meterRegistry.find(AuditLogger.METRIC_OAUTH_REAUTH_REQUIRED).counter()).isNull();
    }

    @Test
    void marksReauthRequiredAndIncrementsMetricWhenCasVersionMatches() {
        OAuthTokenRecord staleExpired = tokenRecord("old-access", "revoked-refresh", NOW.minusSeconds(30), 2L);

        when(tokenVault.findToken(SHOP_KEY)).thenReturn(Optional.of(staleExpired));
        when(tokenClient.refreshAccessToken("shop", "revoked-refresh"))
                .thenThrow(OAuth2TokenClient.TokenExchangeException.permanentReauth("invalid_grant"));
        when(tokenVault.markReauthRequired(SHOP_KEY, "invalid_grant", 2L)).thenReturn(true);

        assertThatThrownBy(() -> coordinator.resolve(SHOP_KEY))
                .isInstanceOf(ApiLinkException.class)
                .extracting(ex -> ((ApiLinkException) ex).errorCode())
                .isEqualTo(ApiLinkException.ErrorCode.REAUTH_REQUIRED);

        verify(tokenVault).markReauthRequired(SHOP_KEY, "invalid_grant", 2L);
        assertThat(meterRegistry.get(AuditLogger.METRIC_OAUTH_REAUTH_REQUIRED)
                .tag("service", "shop").counter().count()).isEqualTo(1.0);
    }

    @Test
    void fixedLockStripesAndBoundedOAuthRateLimitFilterPreventUnboundedMemoryGrowth() throws Exception {
        // 1. Striped locks map 2,000 distinct OwnerServiceKeys into at most LOCK_STRIPE_COUNT locks
        Set<ReentrantLock> observedLocks = new HashSet<>();
        for (int i = 0; i < 2_000; i++) {
            observedLocks.add(coordinator.lockFor(new OwnerServiceKey("owner-" + i, "shop")));
        }
        assertThat(observedLocks.size()).isLessThanOrEqualTo(OAuth2TokenCoordinator.LOCK_STRIPE_COUNT);
        assertThat(coordinator.lockFor(SHOP_KEY)).isSameAs(coordinator.lockFor(new OwnerServiceKey("default", "shop")));

        // 2. OAuthEndpointRateLimitFilter bounds bucket cache size via Caffeine and still enforces 429 per IP
        OAuthEndpointRateLimitFilter filter = new OAuthEndpointRateLimitFilter(2, 50L);
        FilterChain passThrough = (req, res) -> {};

        for (int i = 0; i < 300; i++) {
            MockHttpServletRequest req = new MockHttpServletRequest("GET", "/oauth/launch/ticket-" + i);
            req.setRemoteAddr("10.0." + (i / 256) + "." + (i % 256));
            MockHttpServletResponse res = new MockHttpServletResponse();
            filter.doFilter(req, res, passThrough);
            assertThat(res.getStatus()).isEqualTo(200);
        }
        assertThat(filter.estimatedBucketCount()).isLessThanOrEqualTo(50L);

        // Verify per-IP 429 enforcement still works accurately
        for (int i = 0; i < 2; i++) {
            MockHttpServletRequest req = new MockHttpServletRequest("GET", "/oauth/shop/callback");
            req.setRemoteAddr("198.51.100.7");
            MockHttpServletResponse res = new MockHttpServletResponse();
            filter.doFilter(req, res, passThrough);
            assertThat(res.getStatus()).isEqualTo(200);
        }
        MockHttpServletRequest overflowReq = new MockHttpServletRequest("GET", "/oauth/shop/callback");
        overflowReq.setRemoteAddr("198.51.100.7");
        MockHttpServletResponse overflowRes = new MockHttpServletResponse();
        filter.doFilter(overflowReq, overflowRes, passThrough);
        assertThat(overflowRes.getStatus()).isEqualTo(429);
        assertThat(overflowRes.getHeader("Retry-After")).isNotBlank();

        // 3. Context-path prefixed OAuth requests are still rate-limited (no fail-open bypass)
        for (int i = 0; i < 2; i++) {
            MockHttpServletRequest ctxReq = new MockHttpServletRequest("GET", "/apilink/oauth/launch/t-" + i);
            ctxReq.setContextPath("/apilink");
            ctxReq.setRemoteAddr("203.0.113.55");
            MockHttpServletResponse ctxRes = new MockHttpServletResponse();
            filter.doFilter(ctxReq, ctxRes, passThrough);
            assertThat(ctxRes.getStatus()).isEqualTo(200);
        }
        MockHttpServletRequest ctxOverflowReq = new MockHttpServletRequest("GET", "/apilink/oauth/shop/callback");
        ctxOverflowReq.setContextPath("/apilink");
        ctxOverflowReq.setRemoteAddr("203.0.113.55");
        MockHttpServletResponse ctxOverflowRes = new MockHttpServletResponse();
        filter.doFilter(ctxOverflowReq, ctxOverflowRes, passThrough);
        assertThat(ctxOverflowRes.getStatus()).isEqualTo(429);
    }

    @Test
    void forceRefreshCooldownUsesBoundedCaffeineCache() {
        OAuthTokenRecord expired = tokenRecord("old-access", "valid-refresh", NOW.plusSeconds(3600), 0L);
        when(tokenVault.findToken(SHOP_KEY)).thenReturn(Optional.of(expired));
        when(tokenClient.refreshAccessToken(eq("shop"), eq("valid-refresh"))).thenReturn(
                new OAuth2TokenClient.TokenResponse(
                        "rotated-access", "rotated-refresh", "Bearer", "orders.read",
                        NOW.plusSeconds(3600), NOW.plusSeconds(86400)
                )
        );
        when(tokenVault.saveRefreshedToken(any(), eq(0L), eq(coordinator.instanceId()))).thenReturn(true);

        CredentialProvider.ResolvedCredential cred = coordinator.forceRefreshIfVersionMatches(SHOP_KEY, 0L);
        assertThat(cred.headerValue()).isEqualTo("Bearer rotated-access");
        assertThat(cred.tokenVersion()).hasValue(1L);
        assertThat(coordinator.forceRefreshEpochCacheSize()).isEqualTo(1L);
    }

    @Test
    void invalidClientKeepsTokenActiveAndReleasesLeaseInsteadOfMarkingReauthRequired() {
        OAuthTokenRecord staleExpired = tokenRecord("old-access", "valid-refresh", NOW.minusSeconds(30), 2L);
        when(tokenVault.findToken(SHOP_KEY)).thenReturn(Optional.of(staleExpired));
        when(tokenClient.refreshAccessToken("shop", "valid-refresh"))
                .thenThrow(OAuth2TokenClient.TokenExchangeException.permanentClientConfig("invalid_client"));

        assertThatThrownBy(() -> coordinator.resolve(SHOP_KEY))
                .isInstanceOf(ApiLinkException.class)
                .satisfies(ex -> {
                    ApiLinkException apiEx = (ApiLinkException) ex;
                    assertThat(apiEx.errorCode()).isEqualTo(ApiLinkException.ErrorCode.UPSTREAM_ERROR);
                    assertThat(apiEx.retryable()).isFalse();
                });

        verify(tokenVault, never()).markReauthRequired(any(), anyString(), anyLong());
        verify(tokenVault).releaseRefreshLease(eq(SHOP_KEY), eq(coordinator.instanceId()), eq("invalid_client"), anyLong());
        assertThat(meterRegistry.find(AuditLogger.METRIC_OAUTH_REAUTH_REQUIRED).counter()).isNull();
    }

    @Test
    void backgroundRefreshSkipsWhenNotDueAndMapsClientConfigErrorWithoutReauth() {
        OAuthTokenStatusRecord freshStatus = new OAuthTokenStatusRecord(
                "default", "shop", OAuthTokenRecord.Status.ACTIVE, "v1", true,
                "Bearer", "orders.read", NOW.plusSeconds(3600), null, null, 1L, NOW,
                NOW.minusSeconds(60), 0, null, null
        );
        when(tokenVault.findTokenStatus(SHOP_KEY)).thenReturn(Optional.of(freshStatus));
        assertThat(coordinator.refreshInBackground(SHOP_KEY).outcome())
                .isEqualTo(OAuth2TokenCoordinator.BackgroundRefreshOutcome.SKIPPED);

        OAuthTokenStatusRecord dueStatus = new OAuthTokenStatusRecord(
                "default", "shop", OAuthTokenRecord.Status.ACTIVE, "v1", true,
                "Bearer", "orders.read", NOW.plusSeconds(3600), null, null, 1L, NOW.minusSeconds(44_000),
                NOW.minusSeconds(44_000), 0, null, null
        );
        OAuthTokenRecord dueRecord = tokenRecord("old-access", "valid-refresh", NOW.plusSeconds(3600), 1L);
        when(tokenVault.findTokenStatus(SHOP_KEY)).thenReturn(Optional.of(dueStatus));
        when(tokenVault.findToken(SHOP_KEY)).thenReturn(Optional.of(dueRecord));
        when(tokenClient.refreshAccessToken("shop", "valid-refresh"))
                .thenThrow(OAuth2TokenClient.TokenExchangeException.permanentClientConfig("invalid_client"));

        OAuth2TokenCoordinator.BackgroundRefreshResult result = coordinator.refreshInBackground(SHOP_KEY);
        assertThat(result.outcome()).isEqualTo(OAuth2TokenCoordinator.BackgroundRefreshOutcome.CLIENT_CONFIG_ERROR);
        assertThat(result.errorCode()).isEqualTo("invalid_client");
        verify(tokenVault, never()).markReauthRequired(any(), anyString(), anyLong());
        verify(tokenVault).releaseRefreshLease(eq(SHOP_KEY), eq(coordinator.instanceId()), eq("invalid_client"), anyLong());
    }

    @Test
    void releasesLeaseInFinallyWhenUnexpectedRuntimeExceptionOccurs() {
        OAuthTokenRecord staleExpired = tokenRecord("old-access", "valid-refresh", NOW.minusSeconds(30), 2L);
        when(tokenVault.findToken(SHOP_KEY)).thenReturn(Optional.of(staleExpired));
        when(tokenClient.refreshAccessToken("shop", "valid-refresh"))
                .thenThrow(new IllegalStateException("unexpected failure"));

        assertThatThrownBy(() -> coordinator.resolve(SHOP_KEY))
                .isInstanceOf(IllegalStateException.class);

        verify(tokenVault).releaseRefreshLease(SHOP_KEY, coordinator.instanceId(), null, 0L);
    }

    private OAuthTokenRecord tokenRecord(String accessToken, String refreshToken, Instant expiresAt, long version) {
        TokenCipher.EncryptedPayload encAccess = tokenCipher.encrypt(
                "v1",
                accessToken.getBytes(StandardCharsets.UTF_8),
                AesGcmKeyRingTokenCipher.accessTokenAad("default", "shop")
        );
        byte[] refreshIv = null;
        byte[] refreshCt = null;
        if (refreshToken != null) {
            TokenCipher.EncryptedPayload encRefresh = tokenCipher.encrypt(
                    "v1",
                    refreshToken.getBytes(StandardCharsets.UTF_8),
                    AesGcmKeyRingTokenCipher.refreshTokenAad("default", "shop")
            );
            refreshIv = encRefresh.iv();
            refreshCt = encRefresh.ciphertext();
        }
        return new OAuthTokenRecord(
                "default",
                "shop",
                OAuthTokenRecord.Status.ACTIVE,
                "v1",
                encAccess.iv(),
                encAccess.ciphertext(),
                refreshIv,
                refreshCt,
                "Bearer",
                "orders.read",
                expiresAt,
                NOW.plusSeconds(86400),
                null,
                version,
                NOW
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
                new ApiLinkProperties.OAuthProperties(true, "https://apilink.example.com", 300, 30, "v1", Map.of("v1", AES_KEY_V1)),
                ApiLinkProperties.DefaultsProperties.standard(),
                Map.of("shop", shop)
        );
    }
}
