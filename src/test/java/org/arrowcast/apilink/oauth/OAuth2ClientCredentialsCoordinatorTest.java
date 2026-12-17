package org.arrowcast.apilink.oauth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.OptionalLong;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import org.arrowcast.apilink.config.ApiLinkProperties;
import org.arrowcast.apilink.gateway.AuditLogger;
import org.arrowcast.apilink.spi.ApiLinkException;
import org.arrowcast.apilink.spi.CredentialProvider;
import org.arrowcast.apilink.spi.OwnerServiceKey;
import org.junit.jupiter.api.Test;

class OAuth2ClientCredentialsCoordinatorTest {

    private static final Instant START = Instant.parse("2026-12-17T12:00:00Z");
    private static final OwnerServiceKey BILLING_KEY = OwnerServiceKey.forDefaultOwner("billing");

    @Test
    void cachesTokenAndProactivelyRefreshesWithinSkewWindow() {
        MutableClock clock = new MutableClock(START);
        OAuth2TokenClient tokenClient = mock(OAuth2TokenClient.class);
        when(tokenClient.requestClientCredentialsToken("billing"))
                .thenReturn(new OAuth2TokenClient.TokenResponse(
                        "tok-1", null, "Bearer", "invoices.read", START.plusSeconds(300), null))
                .thenReturn(new OAuth2TokenClient.TokenResponse(
                        "tok-2", null, "Bearer", "invoices.read", START.plusSeconds(600), null));

        OAuth2ClientCredentialsCoordinator coordinator = new OAuth2ClientCredentialsCoordinator(
                billingProperties(60), tokenClient, new AuditLogger(new SimpleMeterRegistry()), clock);

        CredentialProvider.ResolvedCredential first = coordinator.resolve(BILLING_KEY);
        assertThat(first.headerName()).isEqualTo("Authorization");
        assertThat(first.headerValue()).isEqualTo("Bearer tok-1");
        assertThat(first.tokenVersion()).isEqualTo(OptionalLong.of(1L));

        // Redacted toString() on cached record
        OAuth2ClientCredentialsCoordinator.CachedClientToken cached = coordinator.cachedTokenForTest("billing");
        assertThat(cached).isNotNull();
        assertThat(cached.toString()).contains("[REDACTED]").doesNotContain("tok-1");

        // Still fresh (200s remaining > 60s skew) -> cache hit
        clock.advance(Duration.ofSeconds(100));
        CredentialProvider.ResolvedCredential hit = coordinator.resolve(BILLING_KEY);
        assertThat(hit.headerValue()).isEqualTo("Bearer tok-1");
        verify(tokenClient, times(1)).requestClientCredentialsToken("billing");

        // Within skew window (50s remaining <= 60s skew) -> proactive refresh
        clock.advance(Duration.ofSeconds(150));
        CredentialProvider.ResolvedCredential refreshed = coordinator.resolve(BILLING_KEY);
        assertThat(refreshed.headerValue()).isEqualTo("Bearer tok-2");
        assertThat(refreshed.tokenVersion()).isEqualTo(OptionalLong.of(2L));
        verify(tokenClient, times(2)).requestClientCredentialsToken("billing");
    }

    @Test
    void coalescesConcurrentColdStartFetchesIntoSingleUpstreamRequest() throws Exception {
        MutableClock clock = new MutableClock(START);
        OAuth2TokenClient tokenClient = mock(OAuth2TokenClient.class);
        AtomicInteger calls = new AtomicInteger();
        CountDownLatch entered = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);

        when(tokenClient.requestClientCredentialsToken("billing")).thenAnswer(inv -> {
            calls.incrementAndGet();
            entered.countDown();
            release.await(5, TimeUnit.SECONDS);
            return new OAuth2TokenClient.TokenResponse(
                    "shared-tok", null, "Bearer", "invoices.read", START.plusSeconds(600), null);
        });

        OAuth2ClientCredentialsCoordinator coordinator = new OAuth2ClientCredentialsCoordinator(
                billingProperties(60), tokenClient, new AuditLogger(new SimpleMeterRegistry()), clock);

        ExecutorService pool = Executors.newFixedThreadPool(4);
        try {
            List<Future<CredentialProvider.ResolvedCredential>> futures = new ArrayList<>();
            for (int i = 0; i < 4; i++) {
                futures.add(pool.submit(() -> coordinator.resolve(BILLING_KEY)));
            }
            assertThat(entered.await(5, TimeUnit.SECONDS)).isTrue();
            release.countDown();

            for (Future<CredentialProvider.ResolvedCredential> future : futures) {
                assertThat(future.get(5, TimeUnit.SECONDS).headerValue()).isEqualTo("Bearer shared-tok");
            }
            assertThat(calls.get()).isEqualTo(1);
        } finally {
            pool.shutdownNow();
        }
    }

    @Test
    void handlesForceRefreshVersionSkipAnd30SecondCooldown() {
        MutableClock clock = new MutableClock(START);
        OAuth2TokenClient tokenClient = mock(OAuth2TokenClient.class);
        when(tokenClient.requestClientCredentialsToken("billing"))
                .thenReturn(new OAuth2TokenClient.TokenResponse(
                        "tok-v1", null, "Bearer", "invoices.read", START.plusSeconds(600), null))
                .thenReturn(new OAuth2TokenClient.TokenResponse(
                        "tok-v2", null, "Bearer", "invoices.read", START.plusSeconds(900), null))
                .thenReturn(new OAuth2TokenClient.TokenResponse(
                        "tok-v3", null, "Bearer", "invoices.read", START.plusSeconds(1200), null));

        OAuth2ClientCredentialsCoordinator coordinator = new OAuth2ClientCredentialsCoordinator(
                billingProperties(60), tokenClient, new AuditLogger(new SimpleMeterRegistry()), clock);

        CredentialProvider.ResolvedCredential v1 = coordinator.resolve(BILLING_KEY);
        assertThat(v1.tokenVersion()).isEqualTo(OptionalLong.of(1L));

        // 401 on v1 -> force-refreshes to v2 and starts 30s cooldown on v2
        CredentialProvider.ResolvedCredential v2 = coordinator.forceRefreshIfVersionMatches(BILLING_KEY, 1L);
        assertThat(v2.headerValue()).isEqualTo("Bearer tok-v2");
        assertThat(v2.tokenVersion()).isEqualTo(OptionalLong.of(2L));

        // Peer thread with stale v1 skips IdP and receives v2 directly
        CredentialProvider.ResolvedCredential skipped = coordinator.forceRefreshIfVersionMatches(BILLING_KEY, 1L);
        assertThat(skipped.headerValue()).isEqualTo("Bearer tok-v2");
        verify(tokenClient, times(2)).requestClientCredentialsToken("billing");

        // Immediate 401 on v2 within 30s cooldown -> rejected non-retryable without hitting IdP
        clock.advance(Duration.ofSeconds(10));
        assertThatThrownBy(() -> coordinator.forceRefreshIfVersionMatches(BILLING_KEY, 2L))
                .isInstanceOf(ApiLinkException.class)
                .satisfies(ex -> {
                    ApiLinkException aex = (ApiLinkException) ex;
                    assertThat(aex.errorCode()).isEqualTo(ApiLinkException.ErrorCode.UPSTREAM_ERROR);
                    assertThat(aex.retryable()).isFalse();
                });
        verify(tokenClient, times(2)).requestClientCredentialsToken("billing");

        // After 30s cooldown expires -> force-refresh succeeds to v3
        clock.advance(Duration.ofSeconds(25));
        CredentialProvider.ResolvedCredential v3 = coordinator.forceRefreshIfVersionMatches(BILLING_KEY, 2L);
        assertThat(v3.headerValue()).isEqualTo("Bearer tok-v3");
        assertThat(v3.tokenVersion()).isEqualTo(OptionalLong.of(3L));
    }

    @Test
    void evictsStaleTokenOnPermanentClientConfigErrorAndMaps429AndTransientErrors() {
        MutableClock clock = new MutableClock(START);
        SimpleMeterRegistry meters = new SimpleMeterRegistry();
        OAuth2TokenClient tokenClient = mock(OAuth2TokenClient.class);
        when(tokenClient.requestClientCredentialsToken("billing"))
                .thenReturn(new OAuth2TokenClient.TokenResponse(
                        "tok-stale", null, "Bearer", "invoices.read", START.plusSeconds(600), null))
                .thenThrow(OAuth2TokenClient.TokenExchangeException.permanentClientConfig("invalid_scope"))
                .thenThrow(OAuth2TokenClient.TokenExchangeException.rateLimited(42L))
                .thenThrow(OAuth2TokenClient.TokenExchangeException.transientFailure("upstream_http_503", null));

        OAuth2ClientCredentialsCoordinator coordinator = new OAuth2ClientCredentialsCoordinator(
                billingProperties(60), tokenClient, new AuditLogger(meters), clock);

        CredentialProvider.ResolvedCredential initial = coordinator.resolve(BILLING_KEY);
        assertThat(coordinator.cachedTokenForTest("billing")).isNotNull();

        // Permanent 4xx evicts cached token and throws non-retryable UPSTREAM_ERROR
        assertThatThrownBy(() -> coordinator.forceRefreshIfVersionMatches(BILLING_KEY, initial.tokenVersion().getAsLong()))
                .isInstanceOf(ApiLinkException.class)
                .satisfies(ex -> {
                    ApiLinkException aex = (ApiLinkException) ex;
                    assertThat(aex.errorCode()).isEqualTo(ApiLinkException.ErrorCode.UPSTREAM_ERROR);
                    assertThat(aex.retryable()).isFalse();
                });
        assertThat(coordinator.cachedTokenForTest("billing")).isNull();

        // 429 maps to retryable RATE_LIMITED with retryAfterSeconds
        assertThatThrownBy(() -> coordinator.resolve(BILLING_KEY))
                .isInstanceOf(ApiLinkException.class)
                .satisfies(ex -> {
                    ApiLinkException aex = (ApiLinkException) ex;
                    assertThat(aex.errorCode()).isEqualTo(ApiLinkException.ErrorCode.RATE_LIMITED);
                    assertThat(aex.retryable()).isTrue();
                    assertThat(aex.retryAfterSeconds()).isEqualTo(42L);
                });

        // Transient 503 maps to retryable UPSTREAM_ERROR
        assertThatThrownBy(() -> coordinator.resolve(BILLING_KEY))
                .isInstanceOf(ApiLinkException.class)
                .satisfies(ex -> {
                    ApiLinkException aex = (ApiLinkException) ex;
                    assertThat(aex.errorCode()).isEqualTo(ApiLinkException.ErrorCode.UPSTREAM_ERROR);
                    assertThat(aex.retryable()).isTrue();
                });

        // Never increments DB persistence failure counter
        assertThat(meters.find(AuditLogger.METRIC_OAUTH_REFRESH_PERSIST_FAILURES).counter()).isNull();
    }

    private static ApiLinkProperties billingProperties(int refreshSkewSeconds) {
        ApiLinkProperties.ServiceConfig billing = new ApiLinkProperties.ServiceConfig(
                "classpath:specs/local-mock-commerce-oas30.yaml",
                "e1aaf788e85cc2f8d6ff5dc9e4441338c07ff3b7c5ab96a097e40bf397b723f8",
                "https://api.billing.example.com",
                List.of("api.billing.example.com", "auth.billing.example.com"),
                3000,
                15000,
                new ApiLinkProperties.AuthConfig(
                        "oauth2-client-credentials",
                        null,
                        "https://auth.billing.example.com/oauth/token",
                        "billing-client",
                        "billing-secret",
                        "client_secret_basic",
                        List.of("invoices.read"),
                        " ",
                        null,
                        refreshSkewSeconds,
                        Map.of(),
                        Map.of(),
                        null, null, null
                ),
                new ApiLinkProperties.ExposeConfig(List.of("listOrders"), List.of(), List.of())
        );
        return new ApiLinkProperties(
                1,
                new ApiLinkProperties.SecurityProperties(List.of("m".repeat(32)), List.of("a".repeat(32)), 65536, List.of()),
                new ApiLinkProperties.OAuthProperties(false, "", 300, 30, "v1", Map.of()),
                ApiLinkProperties.DefaultsProperties.standard(),
                Map.of("billing", billing)
        );
    }

    private static final class MutableClock extends Clock {

        private final AtomicReference<Instant> current;

        private MutableClock(Instant initial) {
            this.current = new AtomicReference<>(initial);
        }

        void advance(Duration delta) {
            current.updateAndGet(t -> t.plus(delta));
        }

        @Override
        public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return current.get();
        }
    }
}
