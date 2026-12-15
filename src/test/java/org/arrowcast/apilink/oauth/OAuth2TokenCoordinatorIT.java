package org.arrowcast.apilink.oauth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.stream.Collectors;

import io.micrometer.core.instrument.MeterRegistry;
import org.arrowcast.apilink.ApiLinkApplication;
import org.arrowcast.apilink.gateway.AuditLogger;
import org.arrowcast.apilink.spi.ApiLinkException;
import org.arrowcast.apilink.spi.CredentialProvider;
import org.arrowcast.apilink.spi.OwnerServiceKey;
import org.arrowcast.apilink.spi.TokenCipher;
import org.arrowcast.apilink.support.MockUpstreamServer;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.testcontainers.service.connection.ServiceConnection;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;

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
                "apilink.security.mcp-bearer-tokens[0]=coord-mcp-token-0123456789abcdef0123456789abcdef",
                "apilink.security.admin-bearer-tokens[0]=coord-admin-token-0123456789abcdef0123456789abcd",
                "apilink.services.shop.spec-path=classpath:specs/local-mock-commerce-oas30.yaml",
                "apilink.services.shop.spec-sha256=e1aaf788e85cc2f8d6ff5dc9e4441338c07ff3b7c5ab96a097e40bf397b723f8",
                "apilink.services.shop.allowed-hosts[0]=127.0.0.1",
                "apilink.services.shop.auth.type=oauth2-authorization-code",
                "apilink.services.shop.auth.client-id=coord-client",
                "apilink.services.shop.auth.client-secret=coord-secret",
                "apilink.services.shop.auth.client-auth-method=client_secret_basic",
                "apilink.services.shop.auth.scopes[0]=orders.read",
                "apilink.services.shop.auth.refresh-skew-seconds=60",
                "apilink.services.shop.expose.operation-ids[0]=listOrders",
                "apilink.services.shop.expose.enabled-write-tools="
        }
)
class OAuth2TokenCoordinatorIT {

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
    }

    @Autowired
    OAuth2TokenCoordinator coordinator;

    @Autowired
    JdbcTokenVault tokenVault;

    @Autowired
    TokenCipher tokenCipher;

    @Autowired
    JdbcClient jdbcClient;

    @Autowired
    MeterRegistry meterRegistry;

    private final OwnerServiceKey shopKey = OwnerServiceKey.forDefaultOwner("shop");

    @BeforeEach
    void resetState() {
        jdbcClient.sql("DELETE FROM oauth_tokens").update();
        jdbcClient.sql("DELETE FROM oauth_pending_flows").update();
        mockUpstream.resetCounters();
        mockUpstream.setTokenDelayMs(0);
        mockUpstream.setRefreshMode(MockUpstreamServer.RefreshMode.ROTATE_REFRESH);
        if (!coordinator.isRunning()) {
            coordinator.start();
        }
    }

    @Test
    void coalescesConcurrentRefreshesIntoSingleUpstreamCallAndPreservesOmittedRefreshToken() throws Exception {
        seedToken("access-old", "refresh-seed-1", Instant.now().minusSeconds(30));
        mockUpstream.setTokenDelayMs(150);
        mockUpstream.setRefreshMode(MockUpstreamServer.RefreshMode.ROTATE_REFRESH);

        int threads = 8;
        ExecutorService pool = Executors.newFixedThreadPool(threads);
        CountDownLatch startGate = new CountDownLatch(1);
        List<Future<CredentialProvider.ResolvedCredential>> futures = new ArrayList<>();
        try {
            for (int i = 0; i < threads; i++) {
                futures.add(pool.submit(() -> {
                    startGate.await(5, TimeUnit.SECONDS);
                    return coordinator.resolve(shopKey);
                }));
            }
            startGate.countDown();

            Set<String> headers = futures.stream()
                    .map(f -> {
                        try {
                            return f.get(10, TimeUnit.SECONDS).headerValue();
                        } catch (Exception ex) {
                            throw new RuntimeException(ex);
                        }
                    })
                    .collect(Collectors.toSet());

            assertThat(mockUpstream.refreshCalls()).isEqualTo(1);
            assertThat(headers).hasSize(1);
            String rotatedToken = headers.iterator().next();
            assertThat(rotatedToken).startsWith("Bearer access-refreshed-");

            OAuthTokenRecord afterRotation = tokenVault.findToken(shopKey).orElseThrow();
            assertThat(afterRotation.version()).isEqualTo(1L);
            String persistedRefresh = decryptRefresh(afterRotation);
            assertThat(persistedRefresh).startsWith("refresh-rotated-");

            // Expire the access token and verify OMIT_REFRESH preserves the rotated refresh token
            jdbcClient.sql("UPDATE oauth_tokens SET access_token_expires_at = now() - interval '10 seconds' WHERE owner_id = 'default' AND service_id = 'shop'")
                    .update();
            mockUpstream.setTokenDelayMs(0);
            mockUpstream.setRefreshMode(MockUpstreamServer.RefreshMode.OMIT_REFRESH);

            CredentialProvider.ResolvedCredential second = coordinator.resolve(shopKey);
            assertThat(second.headerValue()).startsWith("Bearer access-omitted-refresh-");
            assertThat(mockUpstream.lastRefreshTokenReceived()).isEqualTo(persistedRefresh);

            OAuthTokenRecord afterOmit = tokenVault.findToken(shopKey).orElseThrow();
            assertThat(afterOmit.version()).isEqualTo(2L);
            assertThat(decryptRefresh(afterOmit)).isEqualTo(persistedRefresh);
        } finally {
            pool.shutdownNow();
        }
    }

    @Test
    void marksReauthRequiredOnInvalidGrantAndShortCircuitsFurtherIdpCalls() {
        seedToken("access-old", "refresh-revoked", Instant.now().minusSeconds(30));
        mockUpstream.setRefreshMode(MockUpstreamServer.RefreshMode.INVALID_GRANT);

        double beforeCount = meterRegistry.find(AuditLogger.METRIC_OAUTH_REAUTH_REQUIRED)
                .tag("service", "shop").counter() == null
                ? 0.0
                : meterRegistry.find(AuditLogger.METRIC_OAUTH_REAUTH_REQUIRED).tag("service", "shop").counter().count();

        assertThatThrownBy(() -> coordinator.resolve(shopKey))
                .isInstanceOf(ApiLinkException.class)
                .extracting(ex -> ((ApiLinkException) ex).errorCode())
                .isEqualTo(ApiLinkException.ErrorCode.REAUTH_REQUIRED);

        assertThat(mockUpstream.refreshCalls()).isEqualTo(1);
        OAuthTokenRecord record = tokenVault.findToken(shopKey).orElseThrow();
        assertThat(record.status()).isEqualTo(OAuthTokenRecord.Status.REAUTH_REQUIRED);
        assertThat(record.lastErrorCode()).isEqualTo("invalid_grant");

        assertThat(meterRegistry.get(AuditLogger.METRIC_OAUTH_REAUTH_REQUIRED)
                .tag("service", "shop").counter().count()).isEqualTo(beforeCount + 1.0);

        // Subsequent call must fail closed immediately without calling IdP again
        assertThatThrownBy(() -> coordinator.resolve(shopKey))
                .isInstanceOf(ApiLinkException.class)
                .extracting(ex -> ((ApiLinkException) ex).errorCode())
                .isEqualTo(ApiLinkException.ErrorCode.REAUTH_REQUIRED);
        assertThat(mockUpstream.refreshCalls()).isEqualTo(1);
    }

    @Test
    void doesNotClobberConcurrentlyRotatedTokenOnInvalidGrantForStaleVersion() throws Exception {
        seedToken("access-old-v0", "refresh-stale-v0", Instant.now().minusSeconds(30));
        mockUpstream.setTokenDelayMs(350);
        mockUpstream.setRefreshMode(MockUpstreamServer.RefreshMode.INVALID_GRANT);

        double beforeCount = meterRegistry.find(AuditLogger.METRIC_OAUTH_REAUTH_REQUIRED)
                .tag("service", "shop").counter() == null
                ? 0.0
                : meterRegistry.find(AuditLogger.METRIC_OAUTH_REAUTH_REQUIRED).tag("service", "shop").counter().count();

        ExecutorService pool = Executors.newSingleThreadExecutor();
        try {
            Future<CredentialProvider.ResolvedCredential> inFlight = pool.submit(() -> coordinator.resolve(shopKey));
            // Let worker complete Tx 1 (reading version 0) and block on slow IdP HTTP call
            Thread.sleep(100);

            // Simulate another gateway instance rotating version 0 -> version 1 with a fresh valid token
            TokenCipher.EncryptedPayload encAccess = tokenCipher.encrypt(
                    "v1",
                    "access-fresh-from-peer-v1".getBytes(StandardCharsets.UTF_8),
                    AesGcmKeyRingTokenCipher.accessTokenAad("default", "shop")
            );
            TokenCipher.EncryptedPayload encRefresh = tokenCipher.encrypt(
                    "v1",
                    "refresh-fresh-from-peer-v1".getBytes(StandardCharsets.UTF_8),
                    AesGcmKeyRingTokenCipher.refreshTokenAad("default", "shop")
            );
            boolean peerSaved = tokenVault.saveRefreshedToken(new OAuthTokenRecord(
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
                    Instant.now().plusSeconds(3600),
                    Instant.now().plusSeconds(86400),
                    null,
                    1L,
                    Instant.now()
            ), 0L);
            assertThat(peerSaved).isTrue();

            // Worker receives invalid_grant, CAS markReauthRequired(..., 0L) returns false, re-reads fresh v1 token
            CredentialProvider.ResolvedCredential resolved = inFlight.get(5, TimeUnit.SECONDS);
            assertThat(resolved.headerValue()).isEqualTo("Bearer access-fresh-from-peer-v1");
            assertThat(resolved.tokenVersion()).hasValue(1L);

            OAuthTokenRecord record = tokenVault.findToken(shopKey).orElseThrow();
            assertThat(record.status()).isEqualTo(OAuthTokenRecord.Status.ACTIVE);
            assertThat(record.version()).isEqualTo(1L);

            double afterCount = meterRegistry.find(AuditLogger.METRIC_OAUTH_REAUTH_REQUIRED)
                    .tag("service", "shop").counter() == null
                    ? 0.0
                    : meterRegistry.find(AuditLogger.METRIC_OAUTH_REAUTH_REQUIRED).tag("service", "shop").counter().count();
            assertThat(afterCount).isEqualTo(beforeCount);
        } finally {
            pool.shutdownNow();
        }
    }

    @Test
    void leavesRowUnchangedOnTransient5xxFailure() {
        seedToken("access-old", "refresh-valid", Instant.now().minusSeconds(30));
        mockUpstream.setRefreshMode(MockUpstreamServer.RefreshMode.SERVER_ERROR);

        assertThatThrownBy(() -> coordinator.resolve(shopKey))
                .isInstanceOf(ApiLinkException.class)
                .satisfies(ex -> {
                    ApiLinkException apiEx = (ApiLinkException) ex;
                    assertThat(apiEx.errorCode()).isEqualTo(ApiLinkException.ErrorCode.UPSTREAM_ERROR);
                    assertThat(apiEx.retryable()).isTrue();
                });

        OAuthTokenRecord unchanged = tokenVault.findToken(shopKey).orElseThrow();
        assertThat(unchanged.status()).isEqualTo(OAuthTokenRecord.Status.ACTIVE);
        assertThat(unchanged.version()).isZero();
    }

    @Test
    void enforcesForceRefreshCooldownOnRepeated401ForSameVersionEpoch() {
        seedToken("access-still-valid-by-clock", "refresh-valid", Instant.now().plusSeconds(3600));
        mockUpstream.setRefreshMode(MockUpstreamServer.RefreshMode.ROTATE_REFRESH);

        CredentialProvider.ResolvedCredential forced = coordinator.forceRefreshIfVersionMatches(shopKey, 0L);
        assertThat(forced.tokenVersion()).hasValue(1L);
        assertThat(mockUpstream.refreshCalls()).isEqualTo(1);

        // Immediate repeat force-refresh against the newly persisted version 1 must trip the 30s cooldown
        assertThatThrownBy(() -> coordinator.forceRefreshIfVersionMatches(shopKey, 1L))
                .isInstanceOf(ApiLinkException.class)
                .extracting(ex -> ((ApiLinkException) ex).errorCode())
                .isEqualTo(ApiLinkException.ErrorCode.UPSTREAM_ERROR);
        assertThat(mockUpstream.refreshCalls()).isEqualTo(1);
    }

    @Test
    void smartLifecycleStopDrainsInFlightRefreshBeforeReturning() throws Exception {
        seedToken("access-expired", "refresh-drain", Instant.now().minusSeconds(30));
        mockUpstream.setTokenDelayMs(350);
        mockUpstream.setRefreshMode(MockUpstreamServer.RefreshMode.ROTATE_REFRESH);

        ExecutorService pool = Executors.newSingleThreadExecutor();
        try {
            Future<CredentialProvider.ResolvedCredential> inFlight = pool.submit(() -> coordinator.resolve(shopKey));
            // Give the worker thread a moment to enter the refresh and register on the Phaser
            Thread.sleep(100);

            coordinator.stop();

            // After stop() returns, the in-flight Tx 2 must already be committed
            CredentialProvider.ResolvedCredential result = inFlight.get(5, TimeUnit.SECONDS);
            assertThat(result.headerValue()).startsWith("Bearer access-refreshed-");
            assertThat(tokenVault.findToken(shopKey).orElseThrow().version()).isEqualTo(1L);
        } finally {
            pool.shutdownNow();
            coordinator.start();
        }
    }

    private void seedToken(String accessToken, String refreshToken, Instant accessExpiresAt) {
        TokenCipher.EncryptedPayload encAccess = tokenCipher.encrypt(
                "v1",
                accessToken.getBytes(StandardCharsets.UTF_8),
                AesGcmKeyRingTokenCipher.accessTokenAad("default", "shop")
        );
        TokenCipher.EncryptedPayload encRefresh = tokenCipher.encrypt(
                "v1",
                refreshToken.getBytes(StandardCharsets.UTF_8),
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
                accessExpiresAt,
                Instant.now().plusSeconds(86400),
                null,
                0L,
                Instant.now()
        ));
    }

    private String decryptRefresh(OAuthTokenRecord record) {
        return new String(
                tokenCipher.decrypt(
                        record.keyId(),
                        record.refreshTokenIv(),
                        record.refreshTokenCt(),
                        AesGcmKeyRingTokenCipher.refreshTokenAad(record.ownerId(), record.serviceId())
                ),
                StandardCharsets.UTF_8
        );
    }
}
