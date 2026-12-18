package org.arrowcast.apilink.oauth;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import io.micrometer.core.instrument.MeterRegistry;
import org.arrowcast.apilink.ApiLinkApplication;
import org.arrowcast.apilink.config.ApiLinkProperties;
import org.arrowcast.apilink.gateway.AuditLogger;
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
                "apilink.oauth.background-refresh.enabled=true",
                "apilink.oauth.public-base-url=http://127.0.0.1:8080",
                "apilink.oauth.active-key-id=v1",
                "apilink.oauth.encryption-keys.v1=YXBpbGluay1sb2NhbC1kZXYtYWVzLTI1Ni1rZXktMDE=",
                "apilink.security.mcp-bearer-tokens[0]=bg-mcp-token-0123456789abcdef0123456789abcdef",
                "apilink.security.admin-bearer-tokens[0]=bg-admin-token-0123456789abcdef0123456789abcd",
                "apilink.services.shop.spec-path=classpath:specs/local-mock-commerce-oas30.yaml",
                "apilink.services.shop.spec-sha256=e1aaf788e85cc2f8d6ff5dc9e4441338c07ff3b7c5ab96a097e40bf397b723f8",
                "apilink.services.shop.allowed-hosts[0]=127.0.0.1",
                "apilink.services.shop.auth.type=oauth2-authorization-code",
                "apilink.services.shop.auth.client-id=bg-client",
                "apilink.services.shop.auth.client-secret=bg-secret",
                "apilink.services.shop.auth.client-auth-method=client_secret_basic",
                "apilink.services.shop.auth.scopes[0]=orders.read",
                "apilink.services.shop.auth.refresh-skew-seconds=60",
                "apilink.services.shop.auth.keep-alive-interval-hours=12",
                "apilink.services.shop.expose.operation-ids[0]=listOrders",
                "apilink.services.shop.expose.enabled-write-tools="
        }
)
class OAuth2BackgroundRefreshIT {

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
    private ApiLinkProperties properties;

    @Autowired
    private JdbcTokenVault tokenVault;

    @Autowired
    private TokenCipher tokenCipher;

    @Autowired
    private OAuth2TokenClient tokenClient;

    @Autowired
    private AuditLogger auditLogger;

    @Autowired
    private MeterRegistry meterRegistry;

    @Autowired
    private JdbcClient jdbcClient;

    private final OwnerServiceKey shopKey = OwnerServiceKey.forDefaultOwner("shop");

    @BeforeEach
    void resetState() {
        jdbcClient.sql("DELETE FROM oauth_tokens").update();
        jdbcClient.sql("DELETE FROM oauth_pending_flows").update();
        mockUpstream.resetCounters();
        mockUpstream.setRefreshMode(MockUpstreamServer.RefreshMode.ROTATE_REFRESH);
        mockUpstream.setTokenDelayMs(0);
    }

    @Test
    void twoInstancesClaimDueTokenAtomicallyAndCallProviderExactlyOnce() throws Exception {
        seedToken("access-old", "refresh-v0", Instant.now().plusSeconds(3600), null, Duration.ofHours(13));
        mockUpstream.setTokenDelayMs(250);

        OAuth2TokenCoordinator inst1 = new OAuth2TokenCoordinator(
                properties, tokenVault, tokenCipher, tokenClient, auditLogger,
                Clock.systemUTC(), "instance-1", 60L);
        OAuth2TokenCoordinator inst2 = new OAuth2TokenCoordinator(
                properties, tokenVault, tokenCipher, tokenClient, auditLogger,
                Clock.systemUTC(), "instance-2", 60L);
        OAuth2BackgroundRefreshScheduler sched1 = new OAuth2BackgroundRefreshScheduler(
                properties, tokenVault, inst1, auditLogger);
        OAuth2BackgroundRefreshScheduler sched2 = new OAuth2BackgroundRefreshScheduler(
                properties, tokenVault, inst2, auditLogger);

        CountDownLatch gate = new CountDownLatch(1);
        ExecutorService pool = Executors.newFixedThreadPool(2);
        try {
            Future<Integer> f1 = pool.submit(() -> {
                gate.await(5, TimeUnit.SECONDS);
                return sched1.runSweep();
            });
            Future<Integer> f2 = pool.submit(() -> {
                gate.await(5, TimeUnit.SECONDS);
                return sched2.runSweep();
            });
            gate.countDown();
            int totalAttempted = f1.get(10, TimeUnit.SECONDS) + f2.get(10, TimeUnit.SECONDS);
            assertThat(totalAttempted).isEqualTo(1);
        } finally {
            pool.shutdownNow();
        }

        assertThat(mockUpstream.refreshCalls()).isEqualTo(1);
        OAuthTokenStatusRecord status = tokenVault.findTokenStatus(shopKey).orElseThrow();
        assertThat(status.version()).isEqualTo(1L);
        assertThat(status.refreshLeaseOwner()).isNull();
        assertThat(status.refreshLeaseUntil()).isNull();
        assertThat(status.consecutiveRefreshFailures()).isZero();
    }

    @Test
    void tx2CommitRejectsWhenLeaseOwnerChanged() {
        seedToken("access-v0", "refresh-v0", Instant.now().plusSeconds(3600), null, Duration.ofHours(13));
        assertThat(tokenVault.tryClaimRefreshLease(shopKey, 0L, "instance-1", 1L, true)).isTrue();

        // Simulate lease expiring and instance-2 claiming it
        jdbcClient.sql("UPDATE oauth_tokens SET refresh_lease_owner = 'instance-2', refresh_lease_until = now() + interval '60 seconds'")
                .update();

        OAuthTokenRecord updated = encryptedRecord("access-v1", "refresh-v1", Instant.now().plusSeconds(3600), null, 1L);
        assertThat(tokenVault.saveRefreshedToken(updated, 0L, "instance-1")).isFalse();
        assertThat(tokenVault.saveRefreshedToken(updated, 0L, "instance-2")).isTrue();
    }

    @Test
    void requestPathWaitsOnPeerLeaseAndReturnsFreshTokenWithoutSecondProviderCall() throws Exception {
        seedToken("access-expired", "refresh-v0", Instant.now().minusSeconds(60), null, Duration.ofHours(13));
        mockUpstream.setTokenDelayMs(400);

        OAuth2TokenCoordinator inst1 = new OAuth2TokenCoordinator(
                properties, tokenVault, tokenCipher, tokenClient, auditLogger,
                Clock.systemUTC(), "instance-1", 60L);
        OAuth2TokenCoordinator inst2 = new OAuth2TokenCoordinator(
                properties, tokenVault, tokenCipher, tokenClient, auditLogger,
                Clock.systemUTC(), "instance-2", 60L);

        ExecutorService pool = Executors.newFixedThreadPool(2);
        try {
            Future<OAuth2TokenCoordinator.BackgroundRefreshResult> bgFuture =
                    pool.submit(() -> inst1.refreshInBackground(shopKey));
            Thread.sleep(100);

            Future<CredentialProvider.ResolvedCredential> reqFuture =
                    pool.submit(() -> inst2.resolve(shopKey));

            assertThat(bgFuture.get(10, TimeUnit.SECONDS).outcome())
                    .isEqualTo(OAuth2TokenCoordinator.BackgroundRefreshOutcome.SUCCESS);
            CredentialProvider.ResolvedCredential cred = reqFuture.get(10, TimeUnit.SECONDS);
            assertThat(cred.tokenVersion()).hasValue(1L);
            assertThat(mockUpstream.refreshCalls()).isEqualTo(1);
        } finally {
            pool.shutdownNow();
        }
    }

    @Test
    void requestPathIgnoresBackoffWhileBackgroundPathRespectsIt() {
        seedToken("access-expired", "refresh-v0", Instant.now().minusSeconds(60), null, Duration.ofHours(13));
        // Set backoff: owner NULL, refresh_lease_until in the future
        jdbcClient.sql("UPDATE oauth_tokens SET refresh_lease_owner = NULL, refresh_lease_until = now() + interval '600 seconds'")
                .update();

        OAuth2TokenCoordinator inst = new OAuth2TokenCoordinator(
                properties, tokenVault, tokenCipher, tokenClient, auditLogger,
                Clock.systemUTC(), "instance-1", 60L);

        // Background path honors backoff and skips
        assertThat(inst.refreshInBackground(shopKey).outcome())
                .isEqualTo(OAuth2TokenCoordinator.BackgroundRefreshOutcome.SKIPPED);
        assertThat(mockUpstream.refreshCalls()).isZero();

        // Request path ignores backoff and refreshes immediately
        CredentialProvider.ResolvedCredential cred = inst.resolve(shopKey);
        assertThat(cred.tokenVersion()).hasValue(1L);
        assertThat(mockUpstream.refreshCalls()).isEqualTo(1);
    }

    @Test
    void invalidGrantMarksReauthRequiredAndClearsLease() {
        seedToken("access-v0", "refresh-revoked", Instant.now().plusSeconds(3600), null, Duration.ofHours(13));
        mockUpstream.setRefreshMode(MockUpstreamServer.RefreshMode.INVALID_GRANT);

        OAuth2TokenCoordinator inst = new OAuth2TokenCoordinator(
                properties, tokenVault, tokenCipher, tokenClient, auditLogger,
                Clock.systemUTC(), "instance-1", 60L);

        OAuth2TokenCoordinator.BackgroundRefreshResult result = inst.refreshInBackground(shopKey);
        assertThat(result.outcome()).isEqualTo(OAuth2TokenCoordinator.BackgroundRefreshOutcome.REAUTH_REQUIRED);

        OAuthTokenStatusRecord status = tokenVault.findTokenStatus(shopKey).orElseThrow();
        assertThat(status.status()).isEqualTo(OAuthTokenRecord.Status.REAUTH_REQUIRED);
        assertThat(status.refreshLeaseOwner()).isNull();
        assertThat(status.refreshLeaseUntil()).isNull();
    }

    private void seedToken(
            String accessToken,
            String refreshToken,
            Instant accessExpiresAt,
            Instant refreshExpiresAt,
            Duration age
    ) {
        tokenVault.upsertInitialToken(encryptedRecord(accessToken, refreshToken, accessExpiresAt, refreshExpiresAt, 0L));
        jdbcClient.sql("""
                UPDATE oauth_tokens
                SET last_refreshed_at = now() - (:ageSeconds * interval '1 second')
                WHERE owner_id = :ownerId AND service_id = :serviceId
                """)
                .param("ageSeconds", age.toSeconds())
                .param("ownerId", shopKey.ownerId())
                .param("serviceId", shopKey.serviceId())
                .update();
    }

    private OAuthTokenRecord encryptedRecord(
            String accessToken,
            String refreshToken,
            Instant accessExpiresAt,
            Instant refreshExpiresAt,
            long version
    ) {
        TokenCipher.EncryptedPayload encAccess = tokenCipher.encrypt(
                "v1",
                accessToken.getBytes(StandardCharsets.UTF_8),
                AesGcmKeyRingTokenCipher.accessTokenAad(shopKey.ownerId(), shopKey.serviceId())
        );
        TokenCipher.EncryptedPayload encRefresh = tokenCipher.encrypt(
                "v1",
                refreshToken.getBytes(StandardCharsets.UTF_8),
                AesGcmKeyRingTokenCipher.refreshTokenAad(shopKey.ownerId(), shopKey.serviceId())
        );
        return new OAuthTokenRecord(
                shopKey.ownerId(),
                shopKey.serviceId(),
                OAuthTokenRecord.Status.ACTIVE,
                "v1",
                encAccess.iv(),
                encAccess.ciphertext(),
                encRefresh.iv(),
                encRefresh.ciphertext(),
                "Bearer",
                "orders.read",
                accessExpiresAt,
                refreshExpiresAt,
                null,
                version,
                Instant.now()
        );
    }
}
