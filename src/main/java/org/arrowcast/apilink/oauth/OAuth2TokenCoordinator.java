package org.arrowcast.apilink.oauth;

import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.Objects;
import java.util.Optional;
import java.util.OptionalLong;
import java.util.UUID;
import java.util.concurrent.Phaser;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Supplier;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import org.arrowcast.apilink.config.ApiLinkProperties;
import org.arrowcast.apilink.gateway.AuditLogger;
import org.arrowcast.apilink.http.SharedHttpClientConfig;
import org.arrowcast.apilink.spi.ApiLinkException;
import org.arrowcast.apilink.spi.CredentialProvider;
import org.arrowcast.apilink.spi.OwnerServiceKey;
import org.arrowcast.apilink.spi.TokenCipher;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.SmartLifecycle;
import org.springframework.http.HttpHeaders;
import org.springframework.stereotype.Component;

/**
 * Single-flight, non-blocking OAuth 2.0 token coordinator:
 * <ul>
 *     <li>Lock-free hot reads for valid tokens beyond {@code refresh-skew-seconds}.</li>
 *     <li>Fixed 256-stripe {@link ReentrantLock} ({@code tryLock(10s)}) plus PostgreSQL per-row
 *         refresh leasing with Tx 1 / HTTP / Tx 2 owner-checked CAS (up to 3 Tx 2 retries: 100ms,
 *         200ms, 400ms) so DB connections are never held across HTTP and multiple instances never
 *         spend the same rotating refresh token concurrently.</li>
 *     <li>Shared refresh path for both request-time and in-process background keep-alive refreshes.</li>
 *     <li>30-second per-token-epoch cooldown on {@code 401} force-refreshes backed by a bounded Caffeine cache.</li>
 *     <li>{@link SmartLifecycle} {@link Phaser} drain at {@code phase = Integer.MAX_VALUE - 1000}
 *         so ECS {@code SIGTERM} waits for in-flight Tx 2 commits.</li>
 * </ul>
 */
@Component
@ConditionalOnProperty(prefix = "apilink.oauth", name = "enabled", havingValue = "true")
public class OAuth2TokenCoordinator implements SmartLifecycle {

    public static final int SHUTDOWN_PHASE = Integer.MAX_VALUE - 1_000;
    public static final long LOCK_TIMEOUT_SECONDS = 10L;
    public static final int LOCK_STRIPE_COUNT = 256;
    public static final long MAX_COOLDOWN_ENTRIES = 10_000L;
    public static final Duration FORCE_REFRESH_COOLDOWN = Duration.ofSeconds(30);
    public static final long PEER_LEASE_WAIT_MS = 5_000L;
    public static final long PEER_LEASE_POLL_MS = 250L;
    public static final Duration MIN_REPORTED_LIFETIME_WAIT = Duration.ofMinutes(15);
    public static final long BASE_BACKOFF_SECONDS = 60L;
    public static final long MAX_BACKOFF_SECONDS = 3_600L;
    public static final long DEFAULT_LEASE_SECONDS = Math.max(
            60L,
            (SharedHttpClientConfig.OAUTH_CONNECT_TIMEOUT_MS + SharedHttpClientConfig.OAUTH_READ_TIMEOUT_MS) / 1000L + 30L
    );
    private static final long[] TX2_RETRY_BACKOFF_MS = { 100L, 200L, 400L };

    private final ApiLinkProperties properties;
    private final JdbcTokenVault tokenVault;
    private final TokenCipher tokenCipher;
    private final OAuth2TokenClient tokenClient;
    private final AuditLogger auditLogger;
    private final Clock clock;
    private final String instanceId;
    private final long leaseSeconds;

    private final ReentrantLock[] lockStripes;
    private final Cache<OwnerServiceKey, ForceRefreshEpoch> forceRefreshEpochs;
    private final Phaser inFlightRefreshes = new Phaser(1);
    private final AtomicBoolean running = new AtomicBoolean(false);
    private final AtomicBoolean shuttingDown = new AtomicBoolean(false);

    @Autowired
    public OAuth2TokenCoordinator(
            ApiLinkProperties properties,
            JdbcTokenVault tokenVault,
            TokenCipher tokenCipher,
            OAuth2TokenClient tokenClient,
            AuditLogger auditLogger
    ) {
        this(properties, tokenVault, tokenCipher, tokenClient, auditLogger, Clock.systemUTC(),
                UUID.randomUUID().toString(), DEFAULT_LEASE_SECONDS);
    }

    OAuth2TokenCoordinator(
            ApiLinkProperties properties,
            JdbcTokenVault tokenVault,
            TokenCipher tokenCipher,
            OAuth2TokenClient tokenClient,
            AuditLogger auditLogger,
            Clock clock
    ) {
        this(properties, tokenVault, tokenCipher, tokenClient, auditLogger, clock,
                UUID.randomUUID().toString(), DEFAULT_LEASE_SECONDS);
    }

    OAuth2TokenCoordinator(
            ApiLinkProperties properties,
            JdbcTokenVault tokenVault,
            TokenCipher tokenCipher,
            OAuth2TokenClient tokenClient,
            AuditLogger auditLogger,
            Clock clock,
            String instanceId,
            long leaseSeconds
    ) {
        this.properties = Objects.requireNonNull(properties, "properties must not be null");
        this.tokenVault = Objects.requireNonNull(tokenVault, "tokenVault must not be null");
        this.tokenCipher = Objects.requireNonNull(tokenCipher, "tokenCipher must not be null");
        this.tokenClient = Objects.requireNonNull(tokenClient, "tokenClient must not be null");
        this.auditLogger = Objects.requireNonNull(auditLogger, "auditLogger must not be null");
        this.clock = Objects.requireNonNull(clock, "clock must not be null");
        this.instanceId = Objects.requireNonNull(instanceId, "instanceId must not be null");
        this.leaseSeconds = Math.max(1L, leaseSeconds);
        this.lockStripes = new ReentrantLock[LOCK_STRIPE_COUNT];
        for (int i = 0; i < LOCK_STRIPE_COUNT; i++) {
            this.lockStripes[i] = new ReentrantLock();
        }
        this.forceRefreshEpochs = Caffeine.newBuilder()
                .maximumSize(MAX_COOLDOWN_ENTRIES)
                .expireAfterWrite(FORCE_REFRESH_COOLDOWN.multipliedBy(2))
                .build();
    }

    public String instanceId() {
        return instanceId;
    }

    public CredentialProvider.ResolvedCredential resolve(OwnerServiceKey key) {
        Objects.requireNonNull(key, "key must not be null");
        int refreshSkewSeconds = refreshSkewSeconds(key.serviceId());

        // Lock-free hot-path read
        OAuthTokenRecord record = requireActiveTokenOrFail(tokenVault.findToken(key), key);
        if (isFreshBeyondSkew(record, refreshSkewSeconds)) {
            return decryptAccessCredential(record);
        }

        return refreshSingleFlight(key, false, -1L, refreshSkewSeconds);
    }

    public CredentialProvider.ResolvedCredential forceRefreshIfVersionMatches(
            OwnerServiceKey key,
            long expectedVersion
    ) {
        Objects.requireNonNull(key, "key must not be null");
        int refreshSkewSeconds = refreshSkewSeconds(key.serviceId());

        // Cooldown guard against 401 refresh storms on the same token epoch
        ForceRefreshEpoch lastEpoch = forceRefreshEpochs.getIfPresent(key);
        if (lastEpoch != null
                && lastEpoch.version() == expectedVersion
                && Duration.between(lastEpoch.timestamp(), clock.instant()).compareTo(FORCE_REFRESH_COOLDOWN) < 0) {
            OAuthTokenRecord current = requireActiveTokenOrFail(tokenVault.findToken(key), key);
            if (current.version() != expectedVersion) {
                return decryptAccessCredential(current);
            }
            throw ApiLinkException.upstreamError(
                    "OAuth token force-refresh is in cooldown for service '" + key.serviceId() + "'", false);
        }

        return refreshSingleFlight(key, true, expectedVersion, refreshSkewSeconds);
    }

    /**
     * Executes a single-flight background keep-alive refresh for {@code key}. Reuses the same
     * per-key stripe lock, PostgreSQL row lease, encryption, Tx 2 retries, and error classification
     * as request-time refreshes. Honors row backoff and skips cleanly when the row is no longer due
     * or already leased by another instance.
     */
    public BackgroundRefreshResult refreshInBackground(OwnerServiceKey key) {
        Objects.requireNonNull(key, "key must not be null");
        if (shuttingDown.get()) {
            return BackgroundRefreshResult.skipped();
        }

        ApiLinkProperties.ServiceConfig service = properties.services().get(key.serviceId());
        if (service == null || service.auth() == null || !service.auth().isOAuth2AuthorizationCode()) {
            return BackgroundRefreshResult.skipped();
        }
        boolean globalEnabled = properties.oauth().backgroundRefresh().isEnabled();
        if (!service.auth().effectiveBackgroundRefreshEnabled(globalEnabled)) {
            return BackgroundRefreshResult.skipped();
        }
        int keepAliveHours = service.auth().effectiveKeepAliveIntervalHours();

        ReentrantLock lock = lockFor(key);
        boolean locked;
        try {
            locked = lock.tryLock(LOCK_TIMEOUT_SECONDS, TimeUnit.SECONDS);
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
            return BackgroundRefreshResult.skipped();
        }
        if (!locked) {
            return BackgroundRefreshResult.skipped();
        }

        try {
            inFlightRefreshes.register();
            try {
                if (shuttingDown.get()) {
                    return BackgroundRefreshResult.skipped();
                }

                Optional<OAuthTokenStatusRecord> statusOpt = tokenVault.findTokenStatus(key);
                if (statusOpt.isEmpty()) {
                    return BackgroundRefreshResult.skipped();
                }
                OAuthTokenStatusRecord statusRow = statusOpt.get();
                if (statusRow.status() != OAuthTokenRecord.Status.ACTIVE || !statusRow.hasRefreshToken()) {
                    return BackgroundRefreshResult.skipped();
                }
                if (!isDueForBackgroundRefresh(
                        statusRow.lastRefreshedAt(),
                        statusRow.refreshTokenExpiresAt(),
                        keepAliveHours,
                        clock.instant()
                )) {
                    return BackgroundRefreshResult.skipped();
                }

                boolean claimed = tokenVault.tryClaimRefreshLease(
                        key, statusRow.version(), instanceId, leaseSeconds, true);
                if (!claimed) {
                    return BackgroundRefreshResult.skipped();
                }

                boolean leaseHeld = true;
                try {
                    Optional<OAuthTokenRecord> currentOpt = tokenVault.findToken(key);
                    if (currentOpt.isEmpty()) {
                        return BackgroundRefreshResult.skipped();
                    }
                    OAuthTokenRecord current = currentOpt.get();
                    if (current.status() != OAuthTokenRecord.Status.ACTIVE || current.version() != statusRow.version()) {
                        return BackgroundRefreshResult.skipped();
                    }
                    if (!current.hasRefreshToken()) {
                        boolean marked = tokenVault.markReauthRequired(key, "missing_refresh_token", current.version());
                        leaseHeld = false;
                        if (marked) {
                            auditLogger.logOAuthReauthRequired(key.ownerId(), key.serviceId(), "missing_refresh_token");
                        }
                        return new BackgroundRefreshResult(BackgroundRefreshOutcome.REAUTH_REQUIRED, "missing_refresh_token");
                    }

                    String refreshToken = decryptRefreshToken(current);
                    OAuth2TokenClient.TokenResponse refreshed;
                    try {
                        refreshed = tokenClient.refreshAccessToken(key.serviceId(), refreshToken);
                    } catch (OAuth2TokenClient.TokenExchangeException ex) {
                        if (ex.isPermanentReauthRequired()) {
                            boolean marked = tokenVault.markReauthRequired(key, ex.errorCode(), current.version());
                            leaseHeld = false;
                            if (marked) {
                                auditLogger.logOAuthReauthRequired(key.ownerId(), key.serviceId(), ex.errorCode());
                            }
                            return new BackgroundRefreshResult(BackgroundRefreshOutcome.REAUTH_REQUIRED, ex.errorCode());
                        }
                        if (ex.isRateLimited()) {
                            tokenVault.releaseRefreshLease(key, instanceId, ex.errorCode(), ex.retryAfterSeconds());
                            leaseHeld = false;
                            auditLogger.logOAuthRefreshFailed(key.ownerId(), key.serviceId(), ex.errorCode(), false);
                            return new BackgroundRefreshResult(BackgroundRefreshOutcome.RATE_LIMITED, ex.errorCode());
                        }
                        long backoff = computeBackoffSeconds(statusRow.consecutiveRefreshFailures() + 1);
                        tokenVault.releaseRefreshLease(key, instanceId, ex.errorCode(), backoff);
                        leaseHeld = false;
                        auditLogger.logOAuthRefreshFailed(key.ownerId(), key.serviceId(), ex.errorCode(), false);
                        if (ex.isPermanentClientConfigError()) {
                            return new BackgroundRefreshResult(BackgroundRefreshOutcome.CLIENT_CONFIG_ERROR, ex.errorCode());
                        }
                        return new BackgroundRefreshResult(BackgroundRefreshOutcome.TRANSIENT_ERROR, ex.errorCode());
                    }

                    OAuthTokenRecord updated = buildUpdatedRecord(key, current, refreshToken, refreshed);
                    boolean persisted;
                    try {
                        persisted = persistWithRetries(updated, current.version(), instanceId);
                    } catch (ApiLinkException ex) {
                        long backoff = computeBackoffSeconds(statusRow.consecutiveRefreshFailures() + 1);
                        safeReleaseLease(key, "tx2_persistence_failed", backoff);
                        leaseHeld = false;
                        return new BackgroundRefreshResult(BackgroundRefreshOutcome.TRANSIENT_ERROR, "tx2_persistence_failed");
                    }

                    if (!persisted) {
                        leaseHeld = false;
                        auditLogger.logOAuthRefreshFailed(key.ownerId(), key.serviceId(), "lease_lost", true);
                        return new BackgroundRefreshResult(BackgroundRefreshOutcome.LEASE_LOST, "lease_lost");
                    }

                    leaseHeld = false;
                    return new BackgroundRefreshResult(BackgroundRefreshOutcome.SUCCESS, null);
                } finally {
                    if (leaseHeld) {
                        safeReleaseLease(key, null, 0L);
                    }
                }
            } finally {
                inFlightRefreshes.arriveAndDeregister();
            }
        } finally {
            lock.unlock();
        }
    }

    private CredentialProvider.ResolvedCredential refreshSingleFlight(
            OwnerServiceKey key,
            boolean forceRefresh,
            long expectedVersion,
            int refreshSkewSeconds
    ) {
        if (shuttingDown.get()) {
            throw ApiLinkException.upstreamError("Gateway is shutting down; OAuth token refresh rejected", true);
        }

        ReentrantLock lock = lockFor(key);
        boolean locked;
        try {
            locked = lock.tryLock(LOCK_TIMEOUT_SECONDS, TimeUnit.SECONDS);
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
            throw ApiLinkException.rateLimited("Interrupted while awaiting OAuth token refresh lock", 5L);
        }
        if (!locked) {
            throw ApiLinkException.rateLimited("OAuth token refresh busy; retry shortly", 5L);
        }

        try {
            inFlightRefreshes.register();
            try {
                if (shuttingDown.get()) {
                    throw ApiLinkException.upstreamError("Gateway is shutting down; OAuth token refresh rejected", true);
                }

                // Tx 1 (<10ms): re-read under lock and immediately release DB connection before HTTP
                OAuthTokenRecord current = requireActiveTokenOrFail(tokenVault.findToken(key), key);
                if (!forceRefresh && isFreshBeyondSkew(current, refreshSkewSeconds)) {
                    return decryptAccessCredential(current);
                }
                if (forceRefresh && current.version() != expectedVersion) {
                    return decryptAccessCredential(current);
                }
                if (forceRefresh) {
                    ForceRefreshEpoch lastEpoch = forceRefreshEpochs.getIfPresent(key);
                    if (lastEpoch != null
                            && lastEpoch.version() == expectedVersion
                            && Duration.between(lastEpoch.timestamp(), clock.instant()).compareTo(FORCE_REFRESH_COOLDOWN) < 0) {
                        throw ApiLinkException.upstreamError(
                                "OAuth token force-refresh is in cooldown for service '" + key.serviceId() + "'", false);
                    }
                }

                if (!current.hasRefreshToken()) {
                    return handlePermanentReauthFailure(
                            key, current.version(), "missing_refresh_token", refreshSkewSeconds,
                            "OAuth service '" + key.serviceId() + "' has no refresh token and requires re-authorization");
                }

                // Claim PostgreSQL row lease (request path ignores backoff: honorBackoff = false)
                boolean claimed = tokenVault.tryClaimRefreshLease(
                        key, current.version(), instanceId, leaseSeconds, false);
                if (!claimed) {
                    ClaimOrFreshResult awaited = awaitPeerLeaseOrClaim(
                            key, current, forceRefresh, expectedVersion, refreshSkewSeconds);
                    if (awaited.resolvedCredential() != null) {
                        return awaited.resolvedCredential();
                    }
                    current = awaited.claimedRecord();
                }

                boolean leaseHeld = true;
                try {
                    String refreshToken = decryptRefreshToken(current);

                    // Outbound IdP HTTP call (no DB transaction or HikariCP connection held)
                    OAuth2TokenClient.TokenResponse refreshed;
                    try {
                        refreshed = tokenClient.refreshAccessToken(key.serviceId(), refreshToken);
                    } catch (OAuth2TokenClient.TokenExchangeException ex) {
                        if (ex.isPermanentReauthRequired()) {
                            leaseHeld = false;
                            return handlePermanentReauthFailure(
                                    key, current.version(), ex.errorCode(), refreshSkewSeconds,
                                    "OAuth refresh rejected by provider (" + ex.errorCode() + "); re-authorization required");
                        }
                        if (ex.isRateLimited()) {
                            safeReleaseLease(key, ex.errorCode(), ex.retryAfterSeconds());
                            leaseHeld = false;
                            auditLogger.logOAuthRefreshFailed(key.ownerId(), key.serviceId(), ex.errorCode(), false);
                            throw ApiLinkException.rateLimited(
                                    "Upstream OAuth token endpoint rate-limited", ex.retryAfterSeconds());
                        }
                        long backoff = computeBackoffSeconds(1);
                        safeReleaseLease(key, ex.errorCode(), backoff);
                        leaseHeld = false;
                        auditLogger.logOAuthRefreshFailed(key.ownerId(), key.serviceId(), ex.errorCode(), false);
                        if (ex.isPermanentClientConfigError()) {
                            throw ApiLinkException.upstreamError(
                                    "OAuth client configuration rejected by provider (" + ex.errorCode() + ")", false);
                        }
                        throw ApiLinkException.upstreamError(
                                "Upstream OAuth token refresh failed (" + ex.errorCode() + ")", true);
                    }

                    OAuthTokenRecord updated = buildUpdatedRecord(key, current, refreshToken, refreshed);

                    // Tx 2 CAS with up to 3 retries (100ms / 200ms / 400ms)
                    boolean persisted = persistWithRetries(updated, current.version(), instanceId);
                    if (!persisted) {
                        leaseHeld = false;
                        OAuthTokenRecord latest = requireActiveTokenOrFail(tokenVault.findToken(key), key);
                        if (isFreshBeyondSkew(latest, refreshSkewSeconds)) {
                            return decryptAccessCredential(latest);
                        }
                        auditLogger.logOAuthRefreshFailed(key.ownerId(), key.serviceId(), "cas_version_conflict", true);
                        throw ApiLinkException.upstreamError("Concurrent OAuth token update conflict", true);
                    }

                    leaseHeld = false;
                    if (forceRefresh) {
                        forceRefreshEpochs.put(key, new ForceRefreshEpoch(updated.version(), clock.instant()));
                    }

                    return new CredentialProvider.ResolvedCredential(
                            HttpHeaders.AUTHORIZATION,
                            updated.tokenType() + " " + refreshed.accessToken(),
                            OptionalLong.of(updated.version())
                    );
                } finally {
                    if (leaseHeld) {
                        safeReleaseLease(key, null, 0L);
                    }
                }
            } finally {
                inFlightRefreshes.arriveAndDeregister();
            }
        } finally {
            lock.unlock();
        }
    }

    private ClaimOrFreshResult awaitPeerLeaseOrClaim(
            OwnerServiceKey key,
            OAuthTokenRecord initial,
            boolean forceRefresh,
            long expectedVersion,
            int refreshSkewSeconds
    ) {
        long deadlineNanos = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(PEER_LEASE_WAIT_MS);
        OAuthTokenRecord current = initial;
        while (System.nanoTime() < deadlineNanos) {
            if (shuttingDown.get()) {
                throw ApiLinkException.upstreamError("Gateway is shutting down; OAuth token refresh rejected", true);
            }
            try {
                Thread.sleep(PEER_LEASE_POLL_MS);
            } catch (InterruptedException ex) {
                Thread.currentThread().interrupt();
                throw ApiLinkException.rateLimited("Interrupted while awaiting peer OAuth token refresh", 5L);
            }

            OAuthTokenRecord latest = requireActiveTokenOrFail(tokenVault.findToken(key), key);
            if (!forceRefresh && isFreshBeyondSkew(latest, refreshSkewSeconds)) {
                return new ClaimOrFreshResult(decryptAccessCredential(latest), null);
            }
            if (forceRefresh && latest.version() != expectedVersion) {
                return new ClaimOrFreshResult(decryptAccessCredential(latest), null);
            }
            if (!latest.hasRefreshToken()) {
                handlePermanentReauthFailure(
                        key, latest.version(), "missing_refresh_token", refreshSkewSeconds,
                        "OAuth service '" + key.serviceId() + "' has no refresh token and requires re-authorization");
            }
            current = latest;
            if (tokenVault.tryClaimRefreshLease(key, current.version(), instanceId, leaseSeconds, false)) {
                return new ClaimOrFreshResult(null, current);
            }
        }
        throw ApiLinkException.rateLimited("OAuth token refresh busy; retry shortly", 5L);
    }

    private OAuthTokenRecord buildUpdatedRecord(
            OwnerServiceKey key,
            OAuthTokenRecord current,
            String previousRefreshToken,
            OAuth2TokenClient.TokenResponse refreshed
    ) {
        // Re-encrypt under active key_id (preserving existing refresh_token if provider omitted it)
        String activeKeyId = properties.oauth().activeKeyId();
        byte[] accessBytes = refreshed.accessToken().getBytes(StandardCharsets.UTF_8);
        TokenCipher.EncryptedPayload encryptedAccess;
        try {
            encryptedAccess = tokenCipher.encrypt(
                    activeKeyId,
                    accessBytes,
                    AesGcmKeyRingTokenCipher.accessTokenAad(key.ownerId(), key.serviceId())
            );
        } finally {
            Arrays.fill(accessBytes, (byte) 0);
        }
        String effectiveRefreshToken = (refreshed.refreshToken() != null && !refreshed.refreshToken().isBlank())
                ? refreshed.refreshToken()
                : previousRefreshToken;
        byte[] refreshBytes = effectiveRefreshToken.getBytes(StandardCharsets.UTF_8);
        TokenCipher.EncryptedPayload encryptedRefresh;
        try {
            encryptedRefresh = tokenCipher.encrypt(
                    activeKeyId,
                    refreshBytes,
                    AesGcmKeyRingTokenCipher.refreshTokenAad(key.ownerId(), key.serviceId())
            );
        } finally {
            Arrays.fill(refreshBytes, (byte) 0);
        }

        Instant effectiveRefreshExpiresAt = refreshed.refreshTokenExpiresAt() != null
                ? refreshed.refreshTokenExpiresAt()
                : current.refreshTokenExpiresAt();
        String effectiveScopes = refreshed.scopes() != null ? refreshed.scopes() : current.scopes();

        return new OAuthTokenRecord(
                key.ownerId(),
                key.serviceId(),
                OAuthTokenRecord.Status.ACTIVE,
                activeKeyId,
                encryptedAccess.iv(),
                encryptedAccess.ciphertext(),
                encryptedRefresh.iv(),
                encryptedRefresh.ciphertext(),
                refreshed.tokenType(),
                effectiveScopes,
                refreshed.accessTokenExpiresAt(),
                effectiveRefreshExpiresAt,
                null,
                current.version() + 1L,
                clock.instant()
        );
    }

    private boolean persistWithRetries(OAuthTokenRecord updated, long expectedVersion, String leaseOwner) {
        RuntimeException lastError = null;
        for (int attempt = 0; attempt <= TX2_RETRY_BACKOFF_MS.length; attempt++) {
            try {
                return tokenVault.saveRefreshedToken(updated, expectedVersion, leaseOwner);
            } catch (RuntimeException ex) {
                lastError = ex;
                if (attempt < TX2_RETRY_BACKOFF_MS.length) {
                    try {
                        Thread.sleep(TX2_RETRY_BACKOFF_MS[attempt]);
                    } catch (InterruptedException ie) {
                        Thread.currentThread().interrupt();
                        break;
                    }
                }
            }
        }
        auditLogger.logOAuthRefreshFailed(
                updated.ownerId(), updated.serviceId(), "tx2_persistence_failed", true);
        throw ApiLinkException.upstreamError(
                "Failed to persist refreshed OAuth token after retries", true, lastError);
    }

    private void safeReleaseLease(OwnerServiceKey key, String errorCode, long backoffSeconds) {
        try {
            tokenVault.releaseRefreshLease(key, instanceId, errorCode, backoffSeconds);
        } catch (RuntimeException ignored) {
            // Lease will expire automatically at refresh_lease_until.
        }
    }

    private CredentialProvider.ResolvedCredential handlePermanentReauthFailure(
            OwnerServiceKey key,
            long expectedVersion,
            String errorCode,
            int refreshSkewSeconds,
            String reauthMessage
    ) {
        boolean marked = tokenVault.markReauthRequired(key, errorCode, expectedVersion);
        if (!marked) {
            Optional<OAuthTokenRecord> latestOpt = tokenVault.findToken(key);
            if (latestOpt.isPresent()) {
                OAuthTokenRecord latest = latestOpt.get();
                if (latest.status() == OAuthTokenRecord.Status.ACTIVE && latest.version() != expectedVersion) {
                    if (isFreshBeyondSkew(latest, refreshSkewSeconds)) {
                        return decryptAccessCredential(latest);
                    }
                    auditLogger.logOAuthRefreshFailed(key.ownerId(), key.serviceId(), "cas_version_conflict", false);
                    throw ApiLinkException.upstreamError("Concurrent OAuth token update conflict", true);
                }
            }
            throw ApiLinkException.reauthRequired(reauthMessage);
        }
        auditLogger.logOAuthReauthRequired(key.ownerId(), key.serviceId(), errorCode);
        throw ApiLinkException.reauthRequired(reauthMessage);
    }

    private OAuthTokenRecord requireActiveTokenOrFail(Optional<OAuthTokenRecord> maybeRecord, OwnerServiceKey key) {
        if (maybeRecord.isEmpty()) {
            throw ApiLinkException.reauthRequired(
                    "OAuth service '" + key.serviceId() + "' is not linked yet; run admin OAuth setup");
        }
        OAuthTokenRecord record = maybeRecord.get();
        if (record.status() == OAuthTokenRecord.Status.REAUTH_REQUIRED) {
            throw ApiLinkException.reauthRequired(
                    "OAuth service '" + key.serviceId() + "' requires re-authorization");
        }
        return record;
    }

    private boolean isFreshBeyondSkew(OAuthTokenRecord record, int refreshSkewSeconds) {
        Instant threshold = clock.instant().plusSeconds(refreshSkewSeconds);
        return record.accessTokenExpiresAt().isAfter(threshold);
    }

    /**
     * Determines whether an {@code ACTIVE} vaulted token is due for a background keep-alive refresh:
     * <ul>
     *     <li>When {@code refreshTokenExpiresAt} is {@code null}: waits {@code keepAliveIntervalHours}.</li>
     *     <li>When {@code refreshTokenExpiresAt} is known: waits {@code min(keepAliveInterval, halfLife)}
     *         with a 15-minute floor to prevent refresh storms on very short reported lifetimes.</li>
     * </ul>
     */
    public static boolean isDueForBackgroundRefresh(
            Instant lastRefreshedAt,
            Instant refreshTokenExpiresAt,
            int keepAliveIntervalHours,
            Instant now
    ) {
        Objects.requireNonNull(now, "now must not be null");
        if (lastRefreshedAt == null) {
            return true;
        }
        Duration keepAlive = Duration.ofHours(Math.max(1, keepAliveIntervalHours));
        Duration wait = keepAlive;
        if (refreshTokenExpiresAt != null) {
            Duration lifetime = Duration.between(lastRefreshedAt, refreshTokenExpiresAt);
            Duration halfLife = lifetime.isNegative() ? Duration.ZERO : lifetime.dividedBy(2);
            Duration flooredHalfLife = halfLife.compareTo(MIN_REPORTED_LIFETIME_WAIT) < 0
                    ? MIN_REPORTED_LIFETIME_WAIT
                    : halfLife;
            if (flooredHalfLife.compareTo(keepAlive) < 0) {
                wait = flooredHalfLife;
            }
        }
        return !now.isBefore(lastRefreshedAt.plus(wait));
    }

    static long computeBackoffSeconds(int failureCount) {
        int exponent = Math.min(10, Math.max(0, failureCount - 1));
        long base = Math.min(MAX_BACKOFF_SECONDS, BASE_BACKOFF_SECONDS * (1L << exponent));
        double jitterFactor = 0.8 + (ThreadLocalRandom.current().nextDouble() * 0.4);
        return Math.max(1L, Math.min(MAX_BACKOFF_SECONDS, Math.round(base * jitterFactor)));
    }

    private CredentialProvider.ResolvedCredential decryptAccessCredential(OAuthTokenRecord record) {
        byte[] plaintext = tokenCipher.decrypt(
                record.keyId(),
                record.accessTokenIv(),
                record.accessTokenCt(),
                AesGcmKeyRingTokenCipher.accessTokenAad(record.ownerId(), record.serviceId())
        );
        try {
            String accessToken = new String(plaintext, StandardCharsets.UTF_8);
            return new CredentialProvider.ResolvedCredential(
                    HttpHeaders.AUTHORIZATION,
                    record.tokenType() + " " + accessToken,
                    OptionalLong.of(record.version())
            );
        } finally {
            Arrays.fill(plaintext, (byte) 0);
        }
    }

    private String decryptRefreshToken(OAuthTokenRecord record) {
        byte[] plaintext = tokenCipher.decrypt(
                record.keyId(),
                record.refreshTokenIv(),
                record.refreshTokenCt(),
                AesGcmKeyRingTokenCipher.refreshTokenAad(record.ownerId(), record.serviceId())
        );
        try {
            return new String(plaintext, StandardCharsets.UTF_8);
        } finally {
            Arrays.fill(plaintext, (byte) 0);
        }
    }

    /**
     * Executes {@code action} while holding the per-key refresh stripe lock with a bounded
     * {@value #LOCK_TIMEOUT_SECONDS}s timeout, returning {@link Optional#empty()} if the lock
     * could not be acquired in time or the thread was interrupted.
     */
    <T> Optional<T> tryExecuteWithKeyLock(OwnerServiceKey key, Supplier<T> action) {
        Objects.requireNonNull(key, "key must not be null");
        Objects.requireNonNull(action, "action must not be null");
        ReentrantLock lock = lockFor(key);
        boolean locked;
        try {
            locked = lock.tryLock(LOCK_TIMEOUT_SECONDS, TimeUnit.SECONDS);
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
            return Optional.empty();
        }
        if (!locked) {
            return Optional.empty();
        }
        try {
            return Optional.ofNullable(action.get());
        } finally {
            lock.unlock();
        }
    }

    ReentrantLock lockFor(OwnerServiceKey key) {
        int h = key.hashCode();
        int spread = h ^ (h >>> 16);
        return lockStripes[spread & (LOCK_STRIPE_COUNT - 1)];
    }

    void clearForceRefreshEpoch(OwnerServiceKey key) {
        Objects.requireNonNull(key, "key must not be null");
        forceRefreshEpochs.invalidate(key);
    }

    long forceRefreshEpochCacheSize() {
        forceRefreshEpochs.cleanUp();
        return forceRefreshEpochs.estimatedSize();
    }

    private int refreshSkewSeconds(String serviceId) {
        ApiLinkProperties.ServiceConfig service = properties.services().get(serviceId);
        if (service == null || service.auth() == null) {
            return 60;
        }
        return service.auth().effectiveRefreshSkewSeconds();
    }

    @Override
    public void start() {
        shuttingDown.set(false);
        running.set(true);
    }

    @Override
    public void stop() {
        if (shuttingDown.compareAndSet(false, true)) {
            inFlightRefreshes.arriveAndAwaitAdvance();
        }
        running.set(false);
    }

    @Override
    public boolean isRunning() {
        return running.get();
    }

    @Override
    public int getPhase() {
        return SHUTDOWN_PHASE;
    }

    public enum BackgroundRefreshOutcome {
        SUCCESS("success"),
        SKIPPED("skipped"),
        RATE_LIMITED("rate_limited"),
        TRANSIENT_ERROR("transient_error"),
        CLIENT_CONFIG_ERROR("client_config_error"),
        REAUTH_REQUIRED("reauth_required"),
        LEASE_LOST("lease_lost");

        private final String metricValue;

        BackgroundRefreshOutcome(String metricValue) {
            this.metricValue = metricValue;
        }

        public String metricValue() {
            return metricValue;
        }
    }

    public record BackgroundRefreshResult(BackgroundRefreshOutcome outcome, String errorCode) {

        public static BackgroundRefreshResult skipped() {
            return new BackgroundRefreshResult(BackgroundRefreshOutcome.SKIPPED, null);
        }
    }

    private record ClaimOrFreshResult(
            CredentialProvider.ResolvedCredential resolvedCredential,
            OAuthTokenRecord claimedRecord
    ) {
    }

    private record ForceRefreshEpoch(long version, Instant timestamp) {
    }
}
