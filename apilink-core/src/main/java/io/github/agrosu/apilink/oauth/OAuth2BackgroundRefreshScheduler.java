package io.github.agrosu.apilink.oauth;

import java.time.Clock;
import java.time.Instant;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

import io.github.agrosu.apilink.config.ApiLinkProperties;
import io.github.agrosu.apilink.gateway.AuditLogger;
import io.github.agrosu.apilink.spi.OAuthTokenRecord;
import io.github.agrosu.apilink.spi.OAuthTokenStatusRecord;
import io.github.agrosu.apilink.spi.OwnerServiceKey;
import io.github.agrosu.apilink.spi.TokenVault;
import io.github.agrosu.apilink.spi.TokenVault.RefreshPosition;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.SmartLifecycle;
import org.springframework.stereotype.Component;

/**
 * Conditional in-process background refresher for PostgreSQL-vaulted
 * {@code oauth2-authorization-code} tokens. Runs on a single daemon thread, selects due
 * candidates via a ciphertext-free projection, caps work at {@value #MAX_ROWS_PER_SWEEP}
 * rows per sweep, and delegates each refresh to
 * {@link OAuth2TokenCoordinator#refreshInBackground}.
 *
 * <p>
 * Stops at {@link #SHUTDOWN_PHASE} ({@code OAuth2TokenCoordinator.SHUTDOWN_PHASE + 100})
 * so in-flight background refreshes drain cleanly before {@link OAuth2TokenCoordinator}
 * begins rejecting work on {@code SIGTERM}.
 */
@Component
@ConditionalOnProperty(prefix = "apilink.oauth", name = "enabled", havingValue = "true")
public class OAuth2BackgroundRefreshScheduler implements SmartLifecycle {

	private static final Logger log = LoggerFactory.getLogger(OAuth2BackgroundRefreshScheduler.class);

	public static final int SHUTDOWN_PHASE = OAuth2TokenCoordinator.SHUTDOWN_PHASE + 100;

	public static final long INITIAL_DELAY_MS = 10_000L;

	public static final long INITIAL_JITTER_MAX_MS = 3_000L;

	public static final long SWEEP_INTERVAL_MS = 60_000L;

	public static final int MAX_ROWS_PER_SWEEP = 25;

	private static final int MAX_CANDIDATES_PER_SWEEP = 500;

	public static final long SHUTDOWN_AWAIT_SECONDS = 20L;

	private final ApiLinkProperties properties;

	private final TokenVault tokenVault;

	private final OAuth2TokenCoordinator tokenCoordinator;

	private final AuditLogger auditLogger;

	private final Clock clock;

	private final AtomicBoolean running = new AtomicBoolean(false);

	private final AtomicBoolean shuttingDown = new AtomicBoolean(false);

	private final AtomicBoolean sweeping = new AtomicBoolean(false);

	// Only the active sweep reads or updates the scan positions.
	private RefreshPosition after;

	private RefreshPosition through;

	private volatile ScheduledExecutorService executor;

	private volatile ScheduledFuture<?> scheduledTask;

	@Autowired
	public OAuth2BackgroundRefreshScheduler(ApiLinkProperties properties, TokenVault tokenVault,
			OAuth2TokenCoordinator tokenCoordinator, AuditLogger auditLogger) {
		this(properties, tokenVault, tokenCoordinator, auditLogger, Clock.systemUTC());
	}

	/**
	 * Visible for testing (including cross-module integration tests in
	 * {@code apilink-server}); not part of the stable public API.
	 */
	public OAuth2BackgroundRefreshScheduler(ApiLinkProperties properties, TokenVault tokenVault,
			OAuth2TokenCoordinator tokenCoordinator, AuditLogger auditLogger, Clock clock) {
		this.properties = Objects.requireNonNull(properties, "properties must not be null");
		this.tokenVault = Objects.requireNonNull(tokenVault, "tokenVault must not be null");
		this.tokenCoordinator = Objects.requireNonNull(tokenCoordinator, "tokenCoordinator must not be null");
		this.auditLogger = Objects.requireNonNull(auditLogger, "auditLogger must not be null");
		this.clock = Objects.requireNonNull(clock, "clock must not be null");
	}

	/**
	 * Runs one bounded sweep of due {@code ACTIVE} tokens. Returns the number of rows
	 * attempted (excluding rows skipped because they were disabled, not due, in backoff,
	 * or claimed by a peer).
	 *
	 * <p>
	 * Visible for testing (including cross-module integration tests in
	 * {@code apilink-server}); not part of the stable public API.
	 */
	public int runSweep() {
		if (shuttingDown.get() || !properties.oauth().backgroundRefresh().isEnabled()
				|| !sweeping.compareAndSet(false, true)) {
			return 0;
		}
		try {
			return sweepPage();
		}
		finally {
			sweeping.set(false);
		}
	}

	private int sweepPage() {
		if (through == null) {
			through = tokenVault.findRefreshScanEnd().orElse(null);
		}
		if (through == null) {
			return 0;
		}

		List<OAuthTokenStatusRecord> candidates = tokenVault.findRefreshCandidates(after, through,
				MAX_CANDIDATES_PER_SWEEP);
		Instant now = clock.instant();
		boolean globalEnabled = properties.oauth().backgroundRefresh().isEnabled();
		int attempted = 0;
		int examined = 0;

		for (OAuthTokenStatusRecord candidate : candidates) {
			if (shuttingDown.get() || attempted >= MAX_ROWS_PER_SWEEP) {
				break;
			}
			after = RefreshPosition.from(candidate);
			examined++;
			if (!isEligibleCandidate(candidate, globalEnabled, now)) {
				continue;
			}

			OwnerServiceKey key = new OwnerServiceKey(candidate.ownerId(), candidate.serviceId());
			OAuth2TokenCoordinator.BackgroundRefreshResult result = tokenCoordinator.refreshInBackground(key);
			if (result.outcome() == OAuth2TokenCoordinator.BackgroundRefreshOutcome.SKIPPED) {
				continue;
			}
			attempted++;
			auditLogger.logOAuthBackgroundRefresh(key.ownerId(), key.serviceId(), result.outcome().metricValue(),
					result.errorCode());
		}
		if (through.equals(after) || (examined == candidates.size() && candidates.size() < MAX_CANDIDATES_PER_SWEEP)) {
			after = null;
			through = null;
		}
		return attempted;
	}

	private boolean isEligibleCandidate(OAuthTokenStatusRecord candidate, boolean globalEnabled, Instant now) {
		if (candidate.status() != OAuthTokenRecord.Status.ACTIVE || !candidate.hasRefreshToken()) {
			return false;
		}
		ApiLinkProperties.ServiceConfig service = properties.services().get(candidate.serviceId());
		if (service == null || service.auth() == null || !service.auth().isOAuth2AuthorizationCode()) {
			return false;
		}
		if (!service.auth().effectiveBackgroundRefreshEnabled(globalEnabled)) {
			return false;
		}
		if (candidate.refreshLeaseUntil() != null && candidate.refreshLeaseUntil().isAfter(now)) {
			return false;
		}
		return OAuth2TokenCoordinator.isDueForBackgroundRefresh(candidate.lastRefreshedAt(),
				candidate.refreshTokenExpiresAt(), service.auth().effectiveKeepAliveIntervalHours(), now);
	}

	private void runSweepSafely() {
		try {
			runSweep();
		}
		catch (RuntimeException ex) {
			log.atWarn()
				.addKeyValue("event_type", AuditLogger.EVENT_OAUTH_BACKGROUND_REFRESH)
				.addKeyValue("decision", "sweep_error")
				.addKeyValue("exception", ex.getClass().getSimpleName())
				.log("OAuth background refresh sweep failed");
		}
	}

	@Override
	public void start() {
		long jitterMs = ThreadLocalRandom.current().nextLong(INITIAL_JITTER_MAX_MS + 1L);
		startWithInitialDelayMs(INITIAL_DELAY_MS + jitterMs);
	}

	void startWithInitialDelayMs(long initialDelayMs) {
		if (!running.compareAndSet(false, true)) {
			return;
		}
		shuttingDown.set(false);
		if (!properties.oauth().backgroundRefresh().isEnabled()) {
			return;
		}
		ScheduledExecutorService exec = Executors.newSingleThreadScheduledExecutor(runnable -> {
			Thread thread = new Thread(runnable, "apilink-oauth-bg-refresh");
			thread.setDaemon(true);
			return thread;
		});
		this.executor = exec;
		this.scheduledTask = exec.scheduleWithFixedDelay(this::runSweepSafely, Math.max(0L, initialDelayMs),
				SWEEP_INTERVAL_MS, TimeUnit.MILLISECONDS);
	}

	@Override
	public void stop() {
		shuttingDown.set(true);
		ScheduledFuture<?> task = this.scheduledTask;
		if (task != null) {
			task.cancel(false);
			this.scheduledTask = null;
		}
		ScheduledExecutorService exec = this.executor;
		if (exec != null) {
			exec.shutdown();
			try {
				if (!exec.awaitTermination(SHUTDOWN_AWAIT_SECONDS, TimeUnit.SECONDS)) {
					exec.shutdownNow();
				}
			}
			catch (InterruptedException ex) {
				Thread.currentThread().interrupt();
				exec.shutdownNow();
			}
			finally {
				this.executor = null;
			}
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

}
