package org.arrowcast.apilink.oauth;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Objects;
import java.util.OptionalLong;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.locks.ReentrantLock;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import com.github.benmanes.caffeine.cache.Ticker;
import org.arrowcast.apilink.config.ApiLinkProperties;
import org.arrowcast.apilink.gateway.AuditLogger;
import org.arrowcast.apilink.spi.ApiLinkException;
import org.arrowcast.apilink.spi.CredentialProvider;
import org.arrowcast.apilink.spi.OwnerServiceKey;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpHeaders;
import org.springframework.stereotype.Component;

/**
 * Always-on, zero-database OAuth 2.0 Client Credentials (RFC 6749 §4.4) token coordinator:
 * <ul>
 *     <li>Lock-free hot reads from a bounded Caffeine cache ({@value #MAX_CACHE_ENTRIES} entries).</li>
 *     <li>Fixed {@value #LOCK_STRIPE_COUNT}-stripe {@link ReentrantLock} ({@code tryLock(10s)}) for
 *         single-flight token acquisition per {@code serviceId}.</li>
 *     <li>Monotonic token-epoch versioning with a 30-second cooldown on {@code 401} force-refreshes.</li>
 *     <li>Stale-token eviction and non-retryable failure on permanent RFC 6749 §5.2 client config errors.</li>
 * </ul>
 */
@Component
public class OAuth2ClientCredentialsCoordinator {

    public static final long LOCK_TIMEOUT_SECONDS = 10L;
    public static final int LOCK_STRIPE_COUNT = 64;
    public static final long MAX_CACHE_ENTRIES = 1_000L;
    public static final Duration CACHE_EXPIRE_AFTER_ACCESS = Duration.ofHours(2);
    public static final Duration FORCE_REFRESH_COOLDOWN = Duration.ofSeconds(30);

    private final ApiLinkProperties properties;
    private final OAuth2TokenClient tokenClient;
    private final AuditLogger auditLogger;
    private final Clock clock;

    private final ReentrantLock[] lockStripes;
    private final Cache<String, CachedClientToken> tokenCache;
    private final Cache<String, ForceRefreshEpoch> forceRefreshEpochs;
    private final AtomicLong epochGenerator = new AtomicLong(0L);

    @Autowired
    public OAuth2ClientCredentialsCoordinator(
            ApiLinkProperties properties,
            OAuth2TokenClient tokenClient,
            AuditLogger auditLogger
    ) {
        this(properties, tokenClient, auditLogger, Clock.systemUTC());
    }

    OAuth2ClientCredentialsCoordinator(
            ApiLinkProperties properties,
            OAuth2TokenClient tokenClient,
            AuditLogger auditLogger,
            Clock clock
    ) {
        this.properties = Objects.requireNonNull(properties, "properties must not be null");
        this.tokenClient = Objects.requireNonNull(tokenClient, "tokenClient must not be null");
        this.auditLogger = Objects.requireNonNull(auditLogger, "auditLogger must not be null");
        this.clock = Objects.requireNonNull(clock, "clock must not be null");

        this.lockStripes = new ReentrantLock[LOCK_STRIPE_COUNT];
        for (int i = 0; i < LOCK_STRIPE_COUNT; i++) {
            this.lockStripes[i] = new ReentrantLock();
        }

        Instant baseInstant = clock.instant();
        Ticker ticker = () -> Duration.between(baseInstant, clock.instant()).toNanos();
        this.tokenCache = Caffeine.newBuilder()
                .ticker(ticker)
                .maximumSize(MAX_CACHE_ENTRIES)
                .expireAfterAccess(CACHE_EXPIRE_AFTER_ACCESS)
                .build();
        this.forceRefreshEpochs = Caffeine.newBuilder()
                .ticker(ticker)
                .maximumSize(MAX_CACHE_ENTRIES)
                .expireAfterWrite(FORCE_REFRESH_COOLDOWN.multipliedBy(2))
                .build();
    }

    public CredentialProvider.ResolvedCredential resolve(OwnerServiceKey key) {
        Objects.requireNonNull(key, "key must not be null");
        String serviceId = key.serviceId();
        int refreshSkewSeconds = refreshSkewSeconds(serviceId);

        CachedClientToken cached = tokenCache.getIfPresent(serviceId);
        if (cached != null && isFreshBeyondSkew(cached, refreshSkewSeconds)) {
            return toCredential(cached);
        }

        return fetchSingleFlight(key, false, -1L, refreshSkewSeconds);
    }

    public CredentialProvider.ResolvedCredential forceRefreshIfVersionMatches(
            OwnerServiceKey key,
            long expectedVersion
    ) {
        Objects.requireNonNull(key, "key must not be null");
        String serviceId = key.serviceId();
        int refreshSkewSeconds = refreshSkewSeconds(serviceId);

        ForceRefreshEpoch lastEpoch = forceRefreshEpochs.getIfPresent(serviceId);
        if (lastEpoch != null
                && lastEpoch.version() == expectedVersion
                && Duration.between(lastEpoch.timestamp(), clock.instant()).compareTo(FORCE_REFRESH_COOLDOWN) < 0) {
            CachedClientToken current = tokenCache.getIfPresent(serviceId);
            if (current != null && current.version() != expectedVersion) {
                return toCredential(current);
            }
            throw ApiLinkException.upstreamError(
                    "OAuth client-credentials force-refresh is in cooldown for service '" + serviceId + "'", false);
        }

        return fetchSingleFlight(key, true, expectedVersion, refreshSkewSeconds);
    }

    private CredentialProvider.ResolvedCredential fetchSingleFlight(
            OwnerServiceKey key,
            boolean forceRefresh,
            long expectedVersion,
            int refreshSkewSeconds
    ) {
        String serviceId = key.serviceId();
        ReentrantLock lock = lockFor(serviceId);
        boolean locked;
        try {
            locked = lock.tryLock(LOCK_TIMEOUT_SECONDS, TimeUnit.SECONDS);
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
            throw ApiLinkException.rateLimited("Interrupted while awaiting OAuth client-credentials lock", 5L);
        }
        if (!locked) {
            throw ApiLinkException.rateLimited("OAuth client-credentials refresh busy; retry shortly", 5L);
        }

        try {
            CachedClientToken current = tokenCache.getIfPresent(serviceId);
            if (!forceRefresh && current != null && isFreshBeyondSkew(current, refreshSkewSeconds)) {
                return toCredential(current);
            }
            if (forceRefresh && current != null && current.version() != expectedVersion
                    && isFreshBeyondSkew(current, refreshSkewSeconds)) {
                return toCredential(current);
            }
            if (forceRefresh) {
                ForceRefreshEpoch lastEpoch = forceRefreshEpochs.getIfPresent(serviceId);
                if (lastEpoch != null
                        && lastEpoch.version() == expectedVersion
                        && Duration.between(lastEpoch.timestamp(), clock.instant()).compareTo(FORCE_REFRESH_COOLDOWN) < 0) {
                    throw ApiLinkException.upstreamError(
                            "OAuth client-credentials force-refresh is in cooldown for service '" + serviceId + "'",
                            false);
                }
            }

            OAuth2TokenClient.TokenResponse response;
            try {
                response = tokenClient.requestClientCredentialsToken(serviceId);
            } catch (OAuth2TokenClient.TokenExchangeException ex) {
                if (ex.isRateLimited()) {
                    auditLogger.logOAuthRefreshFailed(key.ownerId(), serviceId, ex.errorCode(), false);
                    throw ApiLinkException.rateLimited(
                            "Upstream OAuth token endpoint rate-limited", ex.retryAfterSeconds());
                }
                if (ex.isPermanentReauthRequired() || ex.isPermanentClientConfigError()) {
                    tokenCache.invalidate(serviceId);
                    auditLogger.logOAuthRefreshFailed(key.ownerId(), serviceId, ex.errorCode(), false);
                    throw ApiLinkException.upstreamError(
                            "OAuth client-credentials authentication rejected (" + ex.errorCode() + ")", false);
                }
                auditLogger.logOAuthRefreshFailed(key.ownerId(), serviceId, ex.errorCode(), false);
                throw ApiLinkException.upstreamError(
                        "Upstream OAuth client-credentials token request failed (" + ex.errorCode() + ")", true);
            }

            long newVersion = epochGenerator.incrementAndGet();
            CachedClientToken fresh = new CachedClientToken(
                    response.accessToken(),
                    response.tokenType(),
                    response.accessTokenExpiresAt(),
                    newVersion
            );
            tokenCache.put(serviceId, fresh);
            if (forceRefresh) {
                forceRefreshEpochs.put(serviceId, new ForceRefreshEpoch(newVersion, clock.instant()));
            }
            return toCredential(fresh);
        } finally {
            lock.unlock();
        }
    }

    private boolean isFreshBeyondSkew(CachedClientToken token, int refreshSkewSeconds) {
        Instant threshold = clock.instant().plusSeconds(refreshSkewSeconds);
        return token.expiresAt().isAfter(threshold);
    }

    private static CredentialProvider.ResolvedCredential toCredential(CachedClientToken token) {
        return new CredentialProvider.ResolvedCredential(
                HttpHeaders.AUTHORIZATION,
                token.tokenType() + " " + token.accessToken(),
                OptionalLong.of(token.version())
        );
    }

    private int refreshSkewSeconds(String serviceId) {
        ApiLinkProperties.ServiceConfig service = properties.services().get(serviceId);
        if (service == null || service.auth() == null) {
            return 60;
        }
        return service.auth().effectiveRefreshSkewSeconds();
    }

    ReentrantLock lockFor(String serviceId) {
        int h = serviceId.hashCode();
        int spread = h ^ (h >>> 16);
        return lockStripes[spread & (LOCK_STRIPE_COUNT - 1)];
    }

    CachedClientToken cachedTokenForTest(String serviceId) {
        tokenCache.cleanUp();
        return tokenCache.getIfPresent(serviceId);
    }

    record CachedClientToken(
            String accessToken,
            String tokenType,
            Instant expiresAt,
            long version
    ) {
        @Override
        public String toString() {
            return "CachedClientToken[accessToken=[REDACTED], tokenType=" + tokenType
                    + ", expiresAt=" + expiresAt + ", version=" + version + "]";
        }
    }

    private record ForceRefreshEpoch(long version, Instant timestamp) {
    }
}
