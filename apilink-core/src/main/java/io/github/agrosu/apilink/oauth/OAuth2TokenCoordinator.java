package io.github.agrosu.apilink.oauth;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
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

import io.github.agrosu.apilink.config.ApiLinkProperties;
import io.github.agrosu.apilink.gateway.AuditLogger;
import io.github.agrosu.apilink.http.SharedHttpClientConfig;
import io.github.agrosu.apilink.spi.ApiLinkException;
import io.github.agrosu.apilink.spi.CredentialProvider;
import io.github.agrosu.apilink.spi.OAuthTokenRecord;
import io.github.agrosu.apilink.spi.OAuthTokenStatusRecord;
import io.github.agrosu.apilink.spi.OwnerServiceKey;
import io.github.agrosu.apilink.spi.TokenCipher;
import io.github.agrosu.apilink.spi.TokenVault;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.SmartLifecycle;
import org.springframework.http.HttpHeaders;
import org.springframework.stereotype.Service;

@Service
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

	public static final long DEFAULT_LEASE_SECONDS = Math.max(60L,
			(SharedHttpClientConfig.OAUTH_CONNECT_TIMEOUT_MS + SharedHttpClientConfig.OAUTH_READ_TIMEOUT_MS) / 1000L
					+ 30L);

	private static final long[] TX2_RETRY_BACKOFF_MS = { 100L, 200L, 400L };

	private final ApiLinkProperties properties;

	private final TokenVault tokenVault;

	private final TokenCipher tokenCipher;

	private final OAuth2TokenClient tokenClient;

	private final AuditLogger auditLogger;

	private final Clock clock;

	private final String instanceId;

	private final long leaseSeconds;

	private final StripedKeyLocks<OwnerServiceKey> lockStripes;

	private final ForceRefreshCooldownCache<OwnerServiceKey> forceRefreshCooldown;

	private final Phaser inFlightRefreshes = new Phaser(1);

	private final AtomicBoolean running = new AtomicBoolean(false);

	private final AtomicBoolean shuttingDown = new AtomicBoolean(false);

	@Autowired
	public OAuth2TokenCoordinator(ApiLinkProperties properties, TokenVault tokenVault, TokenCipher tokenCipher,
			OAuth2TokenClient tokenClient, AuditLogger auditLogger) {
		this(properties, tokenVault, tokenCipher, tokenClient, auditLogger, Clock.systemUTC(),
				UUID.randomUUID().toString(), DEFAULT_LEASE_SECONDS);
	}

	public OAuth2TokenCoordinator(ApiLinkProperties properties, TokenVault tokenVault, TokenCipher tokenCipher,
			OAuth2TokenClient tokenClient, AuditLogger auditLogger, Clock clock) {
		this(properties, tokenVault, tokenCipher, tokenClient, auditLogger, clock, UUID.randomUUID().toString(),
				DEFAULT_LEASE_SECONDS);
	}

	public OAuth2TokenCoordinator(ApiLinkProperties properties, TokenVault tokenVault, TokenCipher tokenCipher,
			OAuth2TokenClient tokenClient, AuditLogger auditLogger, Clock clock, String instanceId, long leaseSeconds) {
		this.properties = Objects.requireNonNull(properties, "properties must not be null");
		this.tokenVault = Objects.requireNonNull(tokenVault, "tokenVault must not be null");
		this.tokenCipher = Objects.requireNonNull(tokenCipher, "tokenCipher must not be null");
		this.tokenClient = Objects.requireNonNull(tokenClient, "tokenClient must not be null");
		this.auditLogger = Objects.requireNonNull(auditLogger, "auditLogger must not be null");
		this.clock = Objects.requireNonNull(clock, "clock must not be null");
		this.instanceId = Objects.requireNonNull(instanceId, "instanceId must not be null");
		this.leaseSeconds = Math.max(1L, leaseSeconds);
		this.lockStripes = new StripedKeyLocks<>(LOCK_STRIPE_COUNT);
		this.forceRefreshCooldown = new ForceRefreshCooldownCache<>(MAX_COOLDOWN_ENTRIES, FORCE_REFRESH_COOLDOWN, null);
	}

	public String instanceId() {
		return instanceId;
	}

	public CredentialProvider.ResolvedCredential resolve(OwnerServiceKey key) {
		Objects.requireNonNull(key, "key must not be null");
		int refreshSkewSeconds = refreshSkewSeconds(key.serviceId());

		OAuthTokenRecord record = requireActiveTokenOrFail(tokenVault.findToken(key), key);
		if (isFreshBeyondSkew(record, refreshSkewSeconds)) {
			return decryptAccessCredential(record);
		}

		return refreshSingleFlight(key, false, -1L, refreshSkewSeconds);
	}

	public CredentialProvider.ResolvedCredential forceRefreshIfVersionMatches(OwnerServiceKey key,
			long expectedVersion) {
		Objects.requireNonNull(key, "key must not be null");
		int refreshSkewSeconds = refreshSkewSeconds(key.serviceId());

		if (forceRefreshCooldown.isInCooldown(key, expectedVersion, clock.instant())) {
			OAuthTokenRecord current = requireActiveTokenOrFail(tokenVault.findToken(key), key);
			if (current.version() != expectedVersion) {
				return decryptAccessCredential(current);
			}
			throw cooldownException(key.serviceId());
		}

		return refreshSingleFlight(key, true, expectedVersion, refreshSkewSeconds);
	}

	public BackgroundRefreshResult refreshInBackground(OwnerServiceKey key) {
		Objects.requireNonNull(key, "key must not be null");
		if (shuttingDown.get()) {
			return BackgroundRefreshResult.skipped();
		}
		int keepAliveHours = resolveBackgroundKeepAliveHours(key.serviceId());
		if (keepAliveHours <= 0) {
			return BackgroundRefreshResult.skipped();
		}

		return withStripeLockAndPhaser(key, BackgroundRefreshResult.skipped(),
				() -> refreshBackgroundUnderLock(key, keepAliveHours));
	}

	private int resolveBackgroundKeepAliveHours(String serviceId) {
		ApiLinkProperties.ServiceConfig service = properties.services().get(serviceId);
		if (service == null || service.auth() == null || !service.auth().isOAuth2AuthorizationCode()) {
			return -1;
		}
		boolean globalEnabled = properties.oauth().backgroundRefresh().isEnabled();
		if (!service.auth().effectiveBackgroundRefreshEnabled(globalEnabled)) {
			return -1;
		}
		return service.auth().effectiveKeepAliveIntervalHours();
	}

	private BackgroundRefreshResult refreshBackgroundUnderLock(OwnerServiceKey key, int keepAliveHours) {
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
		if (!isDueForBackgroundRefresh(statusRow.lastRefreshedAt(), statusRow.refreshTokenExpiresAt(), keepAliveHours,
				clock.instant())) {
			return BackgroundRefreshResult.skipped();
		}
		if (!tokenVault.tryClaimRefreshLease(key, statusRow.version(), instanceId, leaseSeconds, true)) {
			return BackgroundRefreshResult.skipped();
		}
		return executeBackgroundLeasedRefresh(key, statusRow);
	}

	private BackgroundRefreshResult executeBackgroundLeasedRefresh(OwnerServiceKey key,
			OAuthTokenStatusRecord statusRow) {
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
				markMissingRefreshTokenForBackground(key, current.version());
				leaseHeld = false;
				return new BackgroundRefreshResult(BackgroundRefreshOutcome.REAUTH_REQUIRED, "missing_refresh_token");
			}

			LeasedRefreshOutcome outcome = executeLeasedRefresh(key, current,
					statusRow.consecutiveRefreshFailures() + 1, false);
			leaseHeld = false;
			return toBackgroundResult(outcome);
		}
		finally {
			if (leaseHeld) {
				safeReleaseLease(key, null, 0L);
			}
		}
	}

	private void markMissingRefreshTokenForBackground(OwnerServiceKey key, long version) {
		if (tokenVault.markReauthRequired(key, "missing_refresh_token", version)) {
			auditLogger.logOAuthReauthRequired(key.ownerId(), key.serviceId(), "missing_refresh_token");
		}
	}

	private static BackgroundRefreshResult toBackgroundResult(LeasedRefreshOutcome outcome) {
		return switch (outcome.status()) {
			case SUCCESS -> new BackgroundRefreshResult(BackgroundRefreshOutcome.SUCCESS, null);
			case REAUTH_REQUIRED ->
				new BackgroundRefreshResult(BackgroundRefreshOutcome.REAUTH_REQUIRED, outcome.errorCode());
			case RATE_LIMITED ->
				new BackgroundRefreshResult(BackgroundRefreshOutcome.RATE_LIMITED, outcome.errorCode());
			case CLIENT_CONFIG_ERROR ->
				new BackgroundRefreshResult(BackgroundRefreshOutcome.CLIENT_CONFIG_ERROR, outcome.errorCode());
			case TRANSIENT_ERROR ->
				new BackgroundRefreshResult(BackgroundRefreshOutcome.TRANSIENT_ERROR, outcome.errorCode());
			case LEASE_LOST -> new BackgroundRefreshResult(BackgroundRefreshOutcome.LEASE_LOST, "lease_lost");
		};
	}

	private CredentialProvider.ResolvedCredential refreshSingleFlight(OwnerServiceKey key, boolean forceRefresh,
			long expectedVersion, int refreshSkewSeconds) {
		ensureNotShuttingDown();
		return withStripeLockAndPhaser(key, null,
				() -> refreshSingleFlightUnderLock(key, forceRefresh, expectedVersion, refreshSkewSeconds));
	}

	private CredentialProvider.ResolvedCredential refreshSingleFlightUnderLock(OwnerServiceKey key,
			boolean forceRefresh, long expectedVersion, int refreshSkewSeconds) {
		ensureNotShuttingDown();
		OAuthTokenRecord current = requireActiveTokenOrFail(tokenVault.findToken(key), key);
		if (isAlreadyRefreshedOrFresh(current, forceRefresh, expectedVersion, refreshSkewSeconds)) {
			return decryptAccessCredential(current);
		}
		if (forceRefresh && forceRefreshCooldown.isInCooldown(key, expectedVersion, clock.instant())) {
			throw cooldownException(key.serviceId());
		}
		if (!current.hasRefreshToken()) {
			return handlePermanentReauthFailure(key, current.version(), "missing_refresh_token", refreshSkewSeconds,
					"OAuth service '" + key.serviceId() + "' has no refresh token and requires re-authorization");
		}

		ClaimOrFreshResult claimed = claimLeaseOrAwaitPeer(key, current, forceRefresh, expectedVersion,
				refreshSkewSeconds);
		if (claimed.resolvedCredential() != null) {
			return claimed.resolvedCredential();
		}
		return runClaimedRequestRefresh(key, claimed.claimedRecord(), forceRefresh, refreshSkewSeconds);
	}

	private boolean isAlreadyRefreshedOrFresh(OAuthTokenRecord current, boolean forceRefresh, long expectedVersion,
			int refreshSkewSeconds) {
		if (!forceRefresh) {
			return isFreshBeyondSkew(current, refreshSkewSeconds);
		}
		return current.version() != expectedVersion;
	}

	private ClaimOrFreshResult claimLeaseOrAwaitPeer(OwnerServiceKey key, OAuthTokenRecord current,
			boolean forceRefresh, long expectedVersion, int refreshSkewSeconds) {
		if (tokenVault.tryClaimRefreshLease(key, current.version(), instanceId, leaseSeconds, false)) {
			return new ClaimOrFreshResult(null, current);
		}
		return awaitPeerLeaseOrClaim(key, current, forceRefresh, expectedVersion, refreshSkewSeconds);
	}

	private CredentialProvider.ResolvedCredential runClaimedRequestRefresh(OwnerServiceKey key,
			OAuthTokenRecord current, boolean forceRefresh, int refreshSkewSeconds) {
		boolean leaseHeld = true;
		try {
			LeasedRefreshOutcome outcome = executeLeasedRefresh(key, current, 1, true);
			leaseHeld = false;
			return translateRequestRefreshOutcome(key, current, outcome, forceRefresh, refreshSkewSeconds);
		}
		finally {
			if (leaseHeld) {
				safeReleaseLease(key, null, 0L);
			}
		}
	}

	private CredentialProvider.ResolvedCredential translateRequestRefreshOutcome(OwnerServiceKey key,
			OAuthTokenRecord current, LeasedRefreshOutcome outcome, boolean forceRefresh, int refreshSkewSeconds) {
		return switch (outcome.status()) {
			case SUCCESS -> {
				if (forceRefresh) {
					forceRefreshCooldown.record(key, outcome.updated().version(), clock.instant());
				}
				yield new CredentialProvider.ResolvedCredential(HttpHeaders.AUTHORIZATION,
						outcome.updated().tokenType() + " " + outcome.refreshedAccessToken(),
						OptionalLong.of(outcome.updated().version()));
			}
			case REAUTH_REQUIRED ->
				handlePermanentReauthFailure(key, current.version(), outcome.errorCode(), refreshSkewSeconds,
						"OAuth refresh rejected by provider (" + outcome.errorCode() + "); re-authorization required");
			case RATE_LIMITED -> throw ApiLinkException.rateLimited("Upstream OAuth token endpoint rate-limited",
					outcome.retryAfterSeconds());
			case CLIENT_CONFIG_ERROR -> throw ApiLinkException
				.upstreamError("OAuth client configuration rejected by provider (" + outcome.errorCode() + ")", false);
			case TRANSIENT_ERROR -> throw ApiLinkException
				.upstreamError("Upstream OAuth token refresh failed (" + outcome.errorCode() + ")", true);
			case LEASE_LOST -> recoverOrFailOnLeaseLost(key, refreshSkewSeconds);
		};
	}

	private CredentialProvider.ResolvedCredential recoverOrFailOnLeaseLost(OwnerServiceKey key,
			int refreshSkewSeconds) {
		OAuthTokenRecord latest = requireActiveTokenOrFail(tokenVault.findToken(key), key);
		if (isFreshBeyondSkew(latest, refreshSkewSeconds)) {
			return decryptAccessCredential(latest);
		}
		auditLogger.logOAuthRefreshFailed(key.ownerId(), key.serviceId(), "cas_version_conflict", true);
		throw ApiLinkException.upstreamError("Concurrent OAuth token update conflict", true);
	}

	private <T> T withStripeLockAndPhaser(OwnerServiceKey key, T busyOrInterruptedFallback, Supplier<T> action) {
		ReentrantLock lock = lockStripes.lockFor(key);
		boolean locked;
		try {
			locked = lock.tryLock(LOCK_TIMEOUT_SECONDS, TimeUnit.SECONDS);
		}
		catch (InterruptedException ex) {
			Thread.currentThread().interrupt();
			if (busyOrInterruptedFallback != null) {
				return busyOrInterruptedFallback;
			}
			throw ApiLinkException.rateLimited("Interrupted while awaiting OAuth token refresh lock", 5L);
		}
		if (!locked) {
			if (busyOrInterruptedFallback != null) {
				return busyOrInterruptedFallback;
			}
			throw ApiLinkException.rateLimited("OAuth token refresh busy; retry shortly", 5L);
		}
		try {
			inFlightRefreshes.register();
			try {
				return action.get();
			}
			finally {
				inFlightRefreshes.arriveAndDeregister();
			}
		}
		finally {
			lock.unlock();
		}
	}

	private LeasedRefreshOutcome executeLeasedRefresh(OwnerServiceKey key, OAuthTokenRecord current,
			int failureCountForBackoff, boolean propagateTx2Failure) {
		String refreshToken = decryptRefreshToken(current);
		OAuth2TokenClient.TokenResponse refreshed;
		try {
			refreshed = tokenClient.refreshAccessToken(key.serviceId(), refreshToken);
		}
		catch (OAuth2TokenClient.TokenExchangeException ex) {
			return handleRefreshExchangeException(key, current, ex, failureCountForBackoff, propagateTx2Failure);
		}

		OAuthTokenRecord updated = buildUpdatedRecord(key, current, refreshToken, refreshed);
		return persistRefreshedRecord(key, current, updated, refreshed.accessToken(), failureCountForBackoff,
				propagateTx2Failure);
	}

	private LeasedRefreshOutcome handleRefreshExchangeException(OwnerServiceKey key, OAuthTokenRecord current,
			OAuth2TokenClient.TokenExchangeException ex, int failureCountForBackoff, boolean propagateTx2Failure) {
		if (ex.isPermanentReauthRequired()) {
			if (!propagateTx2Failure && tokenVault.markReauthRequired(key, ex.errorCode(), current.version())) {
				auditLogger.logOAuthReauthRequired(key.ownerId(), key.serviceId(), ex.errorCode());
			}
			return new LeasedRefreshOutcome(LeasedRefreshStatus.REAUTH_REQUIRED, ex.errorCode(), 0L, null, null);
		}
		if (ex.isRateLimited()) {
			safeReleaseLease(key, ex.errorCode(), ex.retryAfterSeconds());
			auditLogger.logOAuthRefreshFailed(key.ownerId(), key.serviceId(), ex.errorCode(), false);
			return new LeasedRefreshOutcome(LeasedRefreshStatus.RATE_LIMITED, ex.errorCode(), ex.retryAfterSeconds(),
					null, null);
		}
		long backoff = computeBackoffSeconds(failureCountForBackoff);
		safeReleaseLease(key, ex.errorCode(), backoff);
		auditLogger.logOAuthRefreshFailed(key.ownerId(), key.serviceId(), ex.errorCode(), false);
		LeasedRefreshStatus status = ex.isPermanentClientConfigError() ? LeasedRefreshStatus.CLIENT_CONFIG_ERROR
				: LeasedRefreshStatus.TRANSIENT_ERROR;
		return new LeasedRefreshOutcome(status, ex.errorCode(), 0L, null, null);
	}

	private LeasedRefreshOutcome persistRefreshedRecord(OwnerServiceKey key, OAuthTokenRecord current,
			OAuthTokenRecord updated, String accessToken, int failureCountForBackoff, boolean propagateTx2Failure) {
		boolean persisted;
		try {
			persisted = persistWithRetries(updated, current.version(), instanceId);
		}
		catch (ApiLinkException ex) {
			if (propagateTx2Failure) {
				throw ex;
			}
			long backoff = computeBackoffSeconds(failureCountForBackoff);
			safeReleaseLease(key, "tx2_persistence_failed", backoff);
			return new LeasedRefreshOutcome(LeasedRefreshStatus.TRANSIENT_ERROR, "tx2_persistence_failed", 0L, null,
					null);
		}
		if (!persisted) {
			if (!propagateTx2Failure) {
				auditLogger.logOAuthRefreshFailed(key.ownerId(), key.serviceId(), "lease_lost", true);
			}
			return new LeasedRefreshOutcome(LeasedRefreshStatus.LEASE_LOST, "lease_lost", 0L, null, null);
		}
		return new LeasedRefreshOutcome(LeasedRefreshStatus.SUCCESS, null, 0L, updated, accessToken);
	}

	private ClaimOrFreshResult awaitPeerLeaseOrClaim(OwnerServiceKey key, OAuthTokenRecord initial,
			boolean forceRefresh, long expectedVersion, int refreshSkewSeconds) {
		long deadlineNanos = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(PEER_LEASE_WAIT_MS);
		OAuthTokenRecord current = initial;
		while (System.nanoTime() < deadlineNanos) {
			ensureNotShuttingDown();
			sleepPeerPoll();
			OAuthTokenRecord latest = requireActiveTokenOrFail(tokenVault.findToken(key), key);
			if (isAlreadyRefreshedOrFresh(latest, forceRefresh, expectedVersion, refreshSkewSeconds)) {
				return new ClaimOrFreshResult(decryptAccessCredential(latest), null);
			}
			if (!latest.hasRefreshToken()) {
				handlePermanentReauthFailure(key, latest.version(), "missing_refresh_token", refreshSkewSeconds,
						"OAuth service '" + key.serviceId() + "' has no refresh token and requires re-authorization");
			}
			current = latest;
			if (tokenVault.tryClaimRefreshLease(key, current.version(), instanceId, leaseSeconds, false)) {
				return new ClaimOrFreshResult(null, current);
			}
		}
		throw ApiLinkException.rateLimited("OAuth token refresh busy; retry shortly", 5L);
	}

	private static void sleepPeerPoll() {
		try {
			Thread.sleep(PEER_LEASE_POLL_MS);
		}
		catch (InterruptedException ex) {
			Thread.currentThread().interrupt();
			throw ApiLinkException.rateLimited("Interrupted while awaiting peer OAuth token refresh", 5L);
		}
	}

	private OAuthTokenRecord buildUpdatedRecord(OwnerServiceKey key, OAuthTokenRecord current,
			String previousRefreshToken, OAuth2TokenClient.TokenResponse refreshed) {
		String activeKeyId = properties.oauth().activeKeyId();
		String effectiveRefreshToken = (refreshed.refreshToken() != null && !refreshed.refreshToken().isBlank())
				? refreshed.refreshToken() : previousRefreshToken;
		OAuth2TokenCrypto.EncryptedTokenPair encrypted = OAuth2TokenCrypto.encryptTokenPair(tokenCipher, activeKeyId,
				key.ownerId(), key.serviceId(), refreshed.accessToken(), effectiveRefreshToken);

		Instant effectiveRefreshExpiresAt = refreshed.refreshTokenExpiresAt() != null
				? refreshed.refreshTokenExpiresAt() : current.refreshTokenExpiresAt();
		String effectiveScopes = refreshed.scopes() != null ? refreshed.scopes() : current.scopes();

		return new OAuthTokenRecord(key.ownerId(), key.serviceId(), OAuthTokenRecord.Status.ACTIVE, activeKeyId,
				encrypted.access().iv(), encrypted.access().ciphertext(), encrypted.refreshIv(),
				encrypted.refreshCiphertext(), refreshed.tokenType(), effectiveScopes, refreshed.accessTokenExpiresAt(),
				effectiveRefreshExpiresAt, null, current.version() + 1L, clock.instant());
	}

	private boolean persistWithRetries(OAuthTokenRecord updated, long expectedVersion, String leaseOwner) {
		RuntimeException lastError = null;
		for (int attempt = 0; attempt <= TX2_RETRY_BACKOFF_MS.length; attempt++) {
			try {
				return tokenVault.saveRefreshedToken(updated, expectedVersion, leaseOwner);
			}
			catch (RuntimeException ex) {
				lastError = ex;
				if (attempt < TX2_RETRY_BACKOFF_MS.length && !sleepBackoff(TX2_RETRY_BACKOFF_MS[attempt])) {
					break;
				}
			}
		}
		auditLogger.logOAuthRefreshFailed(updated.ownerId(), updated.serviceId(), "tx2_persistence_failed", true);
		throw ApiLinkException.upstreamError("Failed to persist refreshed OAuth token after retries", true, lastError);
	}

	private static boolean sleepBackoff(long delayMs) {
		try {
			Thread.sleep(delayMs);
			return true;
		}
		catch (InterruptedException ie) {
			Thread.currentThread().interrupt();
			return false;
		}
	}

	private void safeReleaseLease(OwnerServiceKey key, String errorCode, long backoffSeconds) {
		try {
			tokenVault.releaseRefreshLease(key, instanceId, errorCode, backoffSeconds);
		}
		catch (RuntimeException ignored) {
		}
	}

	private CredentialProvider.ResolvedCredential handlePermanentReauthFailure(OwnerServiceKey key,
			long expectedVersion, String errorCode, int refreshSkewSeconds, String reauthMessage) {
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
			throw ApiLinkException
				.reauthRequired("OAuth service '" + key.serviceId() + "' is not linked yet; run admin OAuth setup");
		}
		OAuthTokenRecord record = maybeRecord.get();
		if (record.status() == OAuthTokenRecord.Status.REAUTH_REQUIRED) {
			throw ApiLinkException.reauthRequired("OAuth service '" + key.serviceId() + "' requires re-authorization");
		}
		return record;
	}

	private boolean isFreshBeyondSkew(OAuthTokenRecord record, int refreshSkewSeconds) {
		Instant threshold = clock.instant().plusSeconds(refreshSkewSeconds);
		return record.accessTokenExpiresAt().isAfter(threshold);
	}

	private void ensureNotShuttingDown() {
		if (shuttingDown.get()) {
			throw ApiLinkException.upstreamError("Gateway is shutting down; OAuth token refresh rejected", true);
		}
	}

	private static ApiLinkException cooldownException(String serviceId) {
		return ApiLinkException
			.upstreamError("OAuth token force-refresh is in cooldown for service '" + serviceId + "'", false);
	}

	public static boolean isDueForBackgroundRefresh(Instant lastRefreshedAt, Instant refreshTokenExpiresAt,
			int keepAliveIntervalHours, Instant now) {
		Objects.requireNonNull(now, "now must not be null");
		if (lastRefreshedAt == null) {
			return true;
		}
		Duration keepAlive = Duration.ofHours(Math.max(1, keepAliveIntervalHours));
		Duration wait = keepAlive;
		if (refreshTokenExpiresAt != null) {
			Duration lifetime = Duration.between(lastRefreshedAt, refreshTokenExpiresAt);
			Duration halfLife = lifetime.isNegative() ? Duration.ZERO : lifetime.dividedBy(2);
			Duration flooredHalfLife = halfLife.compareTo(MIN_REPORTED_LIFETIME_WAIT) < 0 ? MIN_REPORTED_LIFETIME_WAIT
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
		String accessToken = OAuth2TokenCrypto.decryptUtf8(tokenCipher, record.keyId(), record.accessTokenIv(),
				record.accessTokenCt(), TokenCipher.accessTokenAad(record.ownerId(), record.serviceId()));
		return new CredentialProvider.ResolvedCredential(HttpHeaders.AUTHORIZATION,
				record.tokenType() + " " + accessToken, OptionalLong.of(record.version()));
	}

	private String decryptRefreshToken(OAuthTokenRecord record) {
		return OAuth2TokenCrypto.decryptUtf8(tokenCipher, record.keyId(), record.refreshTokenIv(),
				record.refreshTokenCt(), TokenCipher.refreshTokenAad(record.ownerId(), record.serviceId()));
	}

	public <T> Optional<T> tryExecuteWithKeyLock(OwnerServiceKey key, Supplier<T> action) {
		Objects.requireNonNull(key, "key must not be null");
		Objects.requireNonNull(action, "action must not be null");
		ReentrantLock lock = lockStripes.lockFor(key);
		boolean locked;
		try {
			locked = lock.tryLock(LOCK_TIMEOUT_SECONDS, TimeUnit.SECONDS);
		}
		catch (InterruptedException ex) {
			Thread.currentThread().interrupt();
			return Optional.empty();
		}
		if (!locked) {
			return Optional.empty();
		}
		try {
			return Optional.ofNullable(action.get());
		}
		finally {
			lock.unlock();
		}
	}

	ReentrantLock lockFor(OwnerServiceKey key) {
		return lockStripes.lockFor(key);
	}

	public void clearForceRefreshEpoch(OwnerServiceKey key) {
		Objects.requireNonNull(key, "key must not be null");
		forceRefreshCooldown.invalidate(key);
	}

	long forceRefreshEpochCacheSize() {
		return forceRefreshCooldown.estimatedSize();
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

		SUCCESS("success"), SKIPPED("skipped"), RATE_LIMITED("rate_limited"), TRANSIENT_ERROR("transient_error"),
		CLIENT_CONFIG_ERROR("client_config_error"), REAUTH_REQUIRED("reauth_required"), LEASE_LOST("lease_lost");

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

	private enum LeasedRefreshStatus {

		SUCCESS, REAUTH_REQUIRED, RATE_LIMITED, CLIENT_CONFIG_ERROR, TRANSIENT_ERROR, LEASE_LOST

	}

	private record LeasedRefreshOutcome(LeasedRefreshStatus status, String errorCode, long retryAfterSeconds,
			OAuthTokenRecord updated, String refreshedAccessToken) {
	}

	private record ClaimOrFreshResult(CredentialProvider.ResolvedCredential resolvedCredential,
			OAuthTokenRecord claimedRecord) {
	}

}
