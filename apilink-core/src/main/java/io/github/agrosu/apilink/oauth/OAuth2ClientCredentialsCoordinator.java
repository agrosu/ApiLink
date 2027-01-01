package io.github.agrosu.apilink.oauth;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Objects;
import java.util.OptionalLong;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.locks.ReentrantLock;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import com.github.benmanes.caffeine.cache.Ticker;
import io.github.agrosu.apilink.config.ApiLinkProperties;
import io.github.agrosu.apilink.gateway.AuditLogger;
import io.github.agrosu.apilink.spi.ApiLinkException;
import io.github.agrosu.apilink.spi.CredentialProvider;
import io.github.agrosu.apilink.spi.OwnerServiceKey;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpHeaders;
import org.springframework.stereotype.Service;

@Service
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

	private final StripedKeyLocks<String> lockStripes;

	private final Cache<String, CachedClientToken> tokenCache;

	private final ForceRefreshCooldownCache<String> forceRefreshCooldown;

	private final AtomicLong epochGenerator = new AtomicLong(0L);

	@Autowired
	public OAuth2ClientCredentialsCoordinator(ApiLinkProperties properties, OAuth2TokenClient tokenClient,
			AuditLogger auditLogger) {
		this(properties, tokenClient, auditLogger, Clock.systemUTC());
	}

	OAuth2ClientCredentialsCoordinator(ApiLinkProperties properties, OAuth2TokenClient tokenClient,
			AuditLogger auditLogger, Clock clock) {
		this.properties = Objects.requireNonNull(properties, "properties must not be null");
		this.tokenClient = Objects.requireNonNull(tokenClient, "tokenClient must not be null");
		this.auditLogger = Objects.requireNonNull(auditLogger, "auditLogger must not be null");
		this.clock = Objects.requireNonNull(clock, "clock must not be null");
		this.lockStripes = new StripedKeyLocks<>(LOCK_STRIPE_COUNT);

		Instant baseInstant = clock.instant();
		Ticker ticker = () -> Duration.between(baseInstant, clock.instant()).toNanos();
		this.tokenCache = Caffeine.newBuilder()
			.ticker(ticker)
			.maximumSize(MAX_CACHE_ENTRIES)
			.expireAfterAccess(CACHE_EXPIRE_AFTER_ACCESS)
			.build();
		this.forceRefreshCooldown = new ForceRefreshCooldownCache<>(MAX_CACHE_ENTRIES, FORCE_REFRESH_COOLDOWN, ticker);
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

	public CredentialProvider.ResolvedCredential forceRefreshIfVersionMatches(OwnerServiceKey key,
			long expectedVersion) {
		Objects.requireNonNull(key, "key must not be null");
		String serviceId = key.serviceId();
		int refreshSkewSeconds = refreshSkewSeconds(serviceId);

		if (forceRefreshCooldown.isInCooldown(serviceId, expectedVersion, clock.instant())) {
			CachedClientToken current = tokenCache.getIfPresent(serviceId);
			if (current != null && current.version() != expectedVersion) {
				return toCredential(current);
			}
			throw cooldownException(serviceId);
		}

		return fetchSingleFlight(key, true, expectedVersion, refreshSkewSeconds);
	}

	private CredentialProvider.ResolvedCredential fetchSingleFlight(OwnerServiceKey key, boolean forceRefresh,
			long expectedVersion, int refreshSkewSeconds) {
		String serviceId = key.serviceId();
		ReentrantLock lock = lockStripes.lockFor(serviceId);
		acquireStripeLock(lock);
		try {
			return fetchUnderLock(key, forceRefresh, expectedVersion, refreshSkewSeconds);
		}
		finally {
			lock.unlock();
		}
	}

	private CredentialProvider.ResolvedCredential fetchUnderLock(OwnerServiceKey key, boolean forceRefresh,
			long expectedVersion, int refreshSkewSeconds) {
		String serviceId = key.serviceId();
		CachedClientToken current = tokenCache.getIfPresent(serviceId);
		if (isReusableUnderLock(current, forceRefresh, expectedVersion, refreshSkewSeconds)) {
			return toCredential(current);
		}
		if (forceRefresh && forceRefreshCooldown.isInCooldown(serviceId, expectedVersion, clock.instant())) {
			throw cooldownException(serviceId);
		}

		OAuth2TokenClient.TokenResponse response = requestTokenOrTranslateError(key);
		long newVersion = epochGenerator.incrementAndGet();
		CachedClientToken fresh = new CachedClientToken(response.accessToken(), response.tokenType(),
				response.accessTokenExpiresAt(), newVersion);
		tokenCache.put(serviceId, fresh);
		if (forceRefresh) {
			forceRefreshCooldown.record(serviceId, newVersion, clock.instant());
		}
		return toCredential(fresh);
	}

	private boolean isReusableUnderLock(CachedClientToken current, boolean forceRefresh, long expectedVersion,
			int refreshSkewSeconds) {
		if (current == null || !isFreshBeyondSkew(current, refreshSkewSeconds)) {
			return false;
		}
		return !forceRefresh || current.version() != expectedVersion;
	}

	private OAuth2TokenClient.TokenResponse requestTokenOrTranslateError(OwnerServiceKey key) {
		String serviceId = key.serviceId();
		try {
			return tokenClient.requestClientCredentialsToken(serviceId);
		}
		catch (OAuth2TokenClient.TokenExchangeException ex) {
			auditLogger.logOAuthRefreshFailed(key.ownerId(), serviceId, ex.errorCode(), false);
			if (ex.isRateLimited()) {
				throw ApiLinkException.rateLimited("Upstream OAuth token endpoint rate-limited",
						ex.retryAfterSeconds());
			}
			if (ex.isPermanentReauthRequired() || ex.isPermanentClientConfigError()) {
				tokenCache.invalidate(serviceId);
				throw ApiLinkException
					.upstreamError("OAuth client-credentials authentication rejected (" + ex.errorCode() + ")", false);
			}
			throw ApiLinkException
				.upstreamError("Upstream OAuth client-credentials token request failed (" + ex.errorCode() + ")", true);
		}
	}

	private static void acquireStripeLock(ReentrantLock lock) {
		boolean locked;
		try {
			locked = lock.tryLock(LOCK_TIMEOUT_SECONDS, java.util.concurrent.TimeUnit.SECONDS);
		}
		catch (InterruptedException ex) {
			Thread.currentThread().interrupt();
			throw ApiLinkException.rateLimited("Interrupted while awaiting OAuth client-credentials lock", 5L);
		}
		if (!locked) {
			throw ApiLinkException.rateLimited("OAuth client-credentials refresh busy; retry shortly", 5L);
		}
	}

	private static ApiLinkException cooldownException(String serviceId) {
		return ApiLinkException.upstreamError(
				"OAuth client-credentials force-refresh is in cooldown for service '" + serviceId + "'", false);
	}

	private boolean isFreshBeyondSkew(CachedClientToken token, int refreshSkewSeconds) {
		Instant threshold = clock.instant().plusSeconds(refreshSkewSeconds);
		return token.expiresAt().isAfter(threshold);
	}

	private static CredentialProvider.ResolvedCredential toCredential(CachedClientToken token) {
		return new CredentialProvider.ResolvedCredential(HttpHeaders.AUTHORIZATION,
				token.tokenType() + " " + token.accessToken(), OptionalLong.of(token.version()));
	}

	private int refreshSkewSeconds(String serviceId) {
		ApiLinkProperties.ServiceConfig service = properties.services().get(serviceId);
		if (service == null || service.auth() == null) {
			return 60;
		}
		return service.auth().effectiveRefreshSkewSeconds();
	}

	ReentrantLock lockFor(String serviceId) {
		return lockStripes.lockFor(serviceId);
	}

	CachedClientToken cachedTokenForTest(String serviceId) {
		tokenCache.cleanUp();
		return tokenCache.getIfPresent(serviceId);
	}

	record CachedClientToken(String accessToken, String tokenType, Instant expiresAt, long version) {
		@Override
		public String toString() {
			return "CachedClientToken[accessToken=[REDACTED], tokenType=" + tokenType + ", expiresAt=" + expiresAt
					+ ", version=" + version + "]";
		}
	}

}
