package io.github.agrosu.apilink.oauth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.Mockito.doCallRealMethod;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import io.github.agrosu.apilink.config.ApiLinkProperties;
import io.github.agrosu.apilink.gateway.AuditLogger;
import io.github.agrosu.apilink.spi.OAuthTokenRecord;
import io.github.agrosu.apilink.spi.OAuthTokenStatusRecord;
import io.github.agrosu.apilink.spi.OwnerServiceKey;
import io.github.agrosu.apilink.spi.TokenVault;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class OAuth2BackgroundRefreshSchedulerTest {

	private static final Instant NOW = Instant.parse("2026-12-18T12:00:00Z");

	private static final Clock FIXED_CLOCK = Clock.fixed(NOW, ZoneOffset.UTC);

	private static final String AES_KEY_V1 = Base64.getEncoder()
		.encodeToString("0123456789abcdef0123456789abcdef".getBytes(StandardCharsets.UTF_8));

	private TokenVault tokenVault;

	private OAuth2TokenCoordinator tokenCoordinator;

	private SimpleMeterRegistry meterRegistry;

	private AuditLogger auditLogger;

	@BeforeEach
	void setUp() {
		tokenVault = mock(TokenVault.class);
		doCallRealMethod().when(tokenVault).findRefreshScanEnd();
		doCallRealMethod().when(tokenVault).findRefreshCandidates(any(), any(), anyInt());
		tokenCoordinator = mock(OAuth2TokenCoordinator.class);
		meterRegistry = new SimpleMeterRegistry();
		auditLogger = new AuditLogger(meterRegistry);
	}

	@Test
	void dueSelectionCovers12hDefaultHalfLifetimeRuleAnd15MinuteFloor() {
		// Unknown refresh_token_expires_at -> 12h default
		assertThat(OAuth2TokenCoordinator
			.isDueForBackgroundRefresh(NOW.minus(Duration.ofHours(11)).minus(Duration.ofMinutes(59)), null, 12, NOW))
			.isFalse();
		assertThat(OAuth2TokenCoordinator.isDueForBackgroundRefresh(NOW.minus(Duration.ofHours(12)), null, 12, NOW))
			.isTrue();

		// Known refresh_token_expires_at (4h lifetime) -> half-life = 2h
		Instant lastRefreshed = NOW.minus(Duration.ofHours(2));
		Instant expires4hLater = lastRefreshed.plus(Duration.ofHours(4));
		assertThat(OAuth2TokenCoordinator.isDueForBackgroundRefresh(lastRefreshed, expires4hLater, 12,
				NOW.minusSeconds(1)))
			.isFalse();
		assertThat(OAuth2TokenCoordinator.isDueForBackgroundRefresh(lastRefreshed, expires4hLater, 12, NOW)).isTrue();

		// Very short reported lifetime (10m) -> 15-minute floor prevents refresh storms
		Instant shortStart = NOW.minus(Duration.ofMinutes(14));
		assertThat(OAuth2TokenCoordinator.isDueForBackgroundRefresh(shortStart, shortStart.plus(Duration.ofMinutes(10)),
				12, NOW))
			.isFalse();
		assertThat(OAuth2TokenCoordinator.isDueForBackgroundRefresh(NOW.minus(Duration.ofMinutes(15)),
				NOW.minus(Duration.ofMinutes(5)), 12, NOW))
			.isTrue();

		// Long reported lifetime (30d) -> capped by keep-alive interval (12h)
		Instant longStart = NOW.minus(Duration.ofHours(12));
		assertThat(OAuth2TokenCoordinator.isDueForBackgroundRefresh(longStart, longStart.plus(Duration.ofDays(30)), 12,
				NOW))
			.isTrue();
	}

	@Test
	void sweepRespectsGlobalAndPerServiceToggleLeasesAnd25RowCap() {
		ApiLinkProperties props = propertiesWith(true, Map.of("shop", serviceConfig("shop", null, 12), "disabledSvc",
				serviceConfig("disabledSvc", false, 12)));
		OAuth2BackgroundRefreshScheduler scheduler = new OAuth2BackgroundRefreshScheduler(props, tokenVault,
				tokenCoordinator, auditLogger, FIXED_CLOCK);

		List<OAuthTokenStatusRecord> candidates = new ArrayList<>();
		// Disabled service -> skipped
		candidates.add(statusRow("owner-disabled", "disabledSvc", NOW.minus(Duration.ofHours(20)), null, null));
		// Active lease/backoff in future -> skipped
		candidates.add(statusRow("owner-leased", "shop", NOW.minus(Duration.ofHours(20)), null, NOW.plusSeconds(120)));
		// Not due yet -> skipped
		candidates.add(statusRow("owner-fresh", "shop", NOW.minus(Duration.ofHours(2)), null, null));
		// 30 due rows -> capped at 25
		for (int i = 0; i < 30; i++) {
			candidates.add(statusRow("owner-" + i, "shop", NOW.minus(Duration.ofHours(13)), null, null));
		}
		when(tokenVault.findRefreshCandidates()).thenReturn(candidates);
		when(tokenCoordinator.refreshInBackground(any())).thenReturn(new OAuth2TokenCoordinator.BackgroundRefreshResult(
				OAuth2TokenCoordinator.BackgroundRefreshOutcome.SUCCESS, null));

		int attempted = scheduler.runSweep();

		assertThat(attempted).isEqualTo(OAuth2BackgroundRefreshScheduler.MAX_ROWS_PER_SWEEP);
		verify(tokenCoordinator, times(OAuth2BackgroundRefreshScheduler.MAX_ROWS_PER_SWEEP)).refreshInBackground(any());
		assertThat(meterRegistry.get(AuditLogger.METRIC_OAUTH_BACKGROUND_REFRESH)
			.tag("service", "shop")
			.tag("outcome", "success")
			.counter()
			.count()).isEqualTo(25.0);
	}

	@Test
	void globalDisableSkipsSweepEntirely() {
		ApiLinkProperties props = propertiesWith(false, Map.of("shop", serviceConfig("shop", true, 12)));
		OAuth2BackgroundRefreshScheduler scheduler = new OAuth2BackgroundRefreshScheduler(props, tokenVault,
				tokenCoordinator, auditLogger, FIXED_CLOCK);

		assertThat(scheduler.runSweep()).isZero();
		verify(tokenVault, never()).findRefreshCandidates();
	}

	@Test
	void recordsOutcomeCountersAndSkipsMetricOnSkippedOutcome() {
		ApiLinkProperties props = propertiesWith(true, Map.of("shop", serviceConfig("shop", null, 12)));
		OAuth2BackgroundRefreshScheduler scheduler = new OAuth2BackgroundRefreshScheduler(props, tokenVault,
				tokenCoordinator, auditLogger, FIXED_CLOCK);

		when(tokenVault.findRefreshCandidates())
			.thenReturn(List.of(statusRow("o1", "shop", NOW.minus(Duration.ofHours(13)), null, null),
					statusRow("o2", "shop", NOW.minus(Duration.ofHours(13)), null, null),
					statusRow("o3", "shop", NOW.minus(Duration.ofHours(13)), null, null),
					statusRow("o4", "shop", NOW.minus(Duration.ofHours(13)), null, null),
					statusRow("o5", "shop", NOW.minus(Duration.ofHours(13)), null, null)));
		when(tokenCoordinator.refreshInBackground(new OwnerServiceKey("o1", "shop")))
			.thenReturn(OAuth2TokenCoordinator.BackgroundRefreshResult.skipped());
		when(tokenCoordinator.refreshInBackground(new OwnerServiceKey("o2", "shop")))
			.thenReturn(new OAuth2TokenCoordinator.BackgroundRefreshResult(
					OAuth2TokenCoordinator.BackgroundRefreshOutcome.RATE_LIMITED, "upstream_429"));
		when(tokenCoordinator.refreshInBackground(new OwnerServiceKey("o3", "shop")))
			.thenReturn(new OAuth2TokenCoordinator.BackgroundRefreshResult(
					OAuth2TokenCoordinator.BackgroundRefreshOutcome.CLIENT_CONFIG_ERROR, "invalid_client"));
		when(tokenCoordinator.refreshInBackground(new OwnerServiceKey("o4", "shop")))
			.thenReturn(new OAuth2TokenCoordinator.BackgroundRefreshResult(
					OAuth2TokenCoordinator.BackgroundRefreshOutcome.TRANSIENT_ERROR, "upstream_http_503"));
		when(tokenCoordinator.refreshInBackground(new OwnerServiceKey("o5", "shop")))
			.thenReturn(new OAuth2TokenCoordinator.BackgroundRefreshResult(
					OAuth2TokenCoordinator.BackgroundRefreshOutcome.REAUTH_REQUIRED, "invalid_grant"));

		assertThat(scheduler.runSweep()).isEqualTo(4);
		assertThat(meterRegistry.find(AuditLogger.METRIC_OAUTH_BACKGROUND_REFRESH).tag("outcome", "skipped").counter())
			.isNull();
		assertThat(meterRegistry.get(AuditLogger.METRIC_OAUTH_BACKGROUND_REFRESH)
			.tag("service", "shop")
			.tag("outcome", "rate_limited")
			.counter()
			.count()).isEqualTo(1.0);
		assertThat(meterRegistry.get(AuditLogger.METRIC_OAUTH_BACKGROUND_REFRESH)
			.tag("service", "shop")
			.tag("outcome", "client_config_error")
			.counter()
			.count()).isEqualTo(1.0);
		assertThat(meterRegistry.get(AuditLogger.METRIC_OAUTH_BACKGROUND_REFRESH)
			.tag("service", "shop")
			.tag("outcome", "transient_error")
			.counter()
			.count()).isEqualTo(1.0);
		assertThat(meterRegistry.get(AuditLogger.METRIC_OAUTH_BACKGROUND_REFRESH)
			.tag("service", "shop")
			.tag("outcome", "reauth_required")
			.counter()
			.count()).isEqualTo(1.0);
	}

	@Test
	void lifecyclePhaseStopsBeforeCoordinatorAndStopDrainsCleanly() throws Exception {
		ApiLinkProperties props = propertiesWith(true, Map.of("shop", serviceConfig("shop", null, 12)));
		OAuth2BackgroundRefreshScheduler scheduler = new OAuth2BackgroundRefreshScheduler(props, tokenVault,
				tokenCoordinator, auditLogger, FIXED_CLOCK);

		assertThat(scheduler.getPhase()).isGreaterThan(OAuth2TokenCoordinator.SHUTDOWN_PHASE);

		CountDownLatch inFlightStarted = new CountDownLatch(1);
		CountDownLatch releaseInFlight = new CountDownLatch(1);
		when(tokenVault.findRefreshCandidates())
			.thenReturn(List.of(statusRow("o1", "shop", NOW.minus(Duration.ofHours(13)), null, null)));
		when(tokenCoordinator.refreshInBackground(any())).thenAnswer(inv -> {
			inFlightStarted.countDown();
			releaseInFlight.await(5, TimeUnit.SECONDS);
			return new OAuth2TokenCoordinator.BackgroundRefreshResult(
					OAuth2TokenCoordinator.BackgroundRefreshOutcome.SUCCESS, null);
		});

		scheduler.startWithInitialDelayMs(0L);
		assertThat(scheduler.isRunning()).isTrue();
		assertThat(inFlightStarted.await(5, TimeUnit.SECONDS)).isTrue();

		ExecutorService stopper = Executors.newSingleThreadExecutor();
		try {
			Future<?> stopFuture = stopper.submit((Runnable) scheduler::stop);
			// stop() must wait while the in-flight sweep is still executing on the
			// scheduler thread
			Thread.sleep(100);
			assertThat(stopFuture.isDone()).isFalse();

			releaseInFlight.countDown();
			stopFuture.get(5, TimeUnit.SECONDS);
		}
		finally {
			releaseInFlight.countDown();
			stopper.shutdownNow();
		}
		assertThat(scheduler.isRunning()).isFalse();
	}

	@Test
	void handlesEmptyCandidatesGlobalDisabledAndNonActiveOrUnknownRowsGracefully() {
		ApiLinkProperties disabledProps = propertiesWith(false, Map.of("shop", serviceConfig("shop", true, 12)));
		OAuth2BackgroundRefreshScheduler disabled = new OAuth2BackgroundRefreshScheduler(disabledProps, tokenVault,
				tokenCoordinator, auditLogger, FIXED_CLOCK);
		disabled.startWithInitialDelayMs(0L);
		assertThat(disabled.runSweep()).isZero();
		disabled.stop();

		ApiLinkProperties props = propertiesWith(true, Map.of("shop", serviceConfig("shop", true, 12)));
		OAuth2BackgroundRefreshScheduler scheduler = new OAuth2BackgroundRefreshScheduler(props, tokenVault,
				tokenCoordinator, auditLogger, FIXED_CLOCK);
		when(tokenVault.findRefreshCandidates()).thenReturn(List.of());
		assertThat(scheduler.runSweep()).isZero();

		OAuthTokenStatusRecord reauthRow = new OAuthTokenStatusRecord("o1", "shop",
				OAuthTokenRecord.Status.REAUTH_REQUIRED, "v1", true, "Bearer", "orders.read", NOW.plusSeconds(3600),
				null, "invalid_grant", 0L, NOW.minus(Duration.ofHours(13)), NOW.minus(Duration.ofHours(13)), 0, null,
				null);
		OAuthTokenStatusRecord unknownSvc = statusRow("o2", "unknown", NOW.minus(Duration.ofHours(13)), null, null);
		when(tokenVault.findRefreshCandidates()).thenReturn(List.of(reauthRow, unknownSvc));
		assertThat(scheduler.runSweep()).isZero();

		when(tokenVault.findRefreshCandidates()).thenThrow(new IllegalStateException("db blip"));
		scheduler.startWithInitialDelayMs(0L);
		scheduler.stop();
	}

	@Test
	void advancesPastAFullPageOfDisabledRowsAndWrapsAfterTheDueRow() {
		var properties = propertiesWith(true, Map.of("shop", serviceConfig("shop", null, 12), "disabledSvc",
				serviceConfig("disabledSvc", false, 12)));
		var scheduler = new OAuth2BackgroundRefreshScheduler(properties, tokenVault, tokenCoordinator, auditLogger,
				FIXED_CLOCK);
		List<OAuthTokenStatusRecord> candidates = new ArrayList<>();
		for (int i = 0; i < 500; i++) {
			candidates.add(statusRow("disabled-" + i, "disabledSvc", NOW.minus(Duration.ofHours(20)), null, null));
		}
		candidates.add(statusRow("due-owner", "shop", NOW.minus(Duration.ofHours(18)), null, null));
		when(tokenVault.findRefreshCandidates()).thenReturn(candidates);
		when(tokenCoordinator.refreshInBackground(any())).thenReturn(new OAuth2TokenCoordinator.BackgroundRefreshResult(
				OAuth2TokenCoordinator.BackgroundRefreshOutcome.SUCCESS, null));

		assertThat(scheduler.runSweep()).isZero();
		assertThat(scheduler.runSweep()).isOne();
		assertThat(scheduler.runSweep()).isZero();
		assertThat(scheduler.runSweep()).isOne();
		verify(tokenCoordinator, times(2)).refreshInBackground(any());
	}

	private static OAuthTokenStatusRecord statusRow(String ownerId, String serviceId, Instant lastRefreshedAt,
			Instant refreshExpiresAt, Instant leaseUntil) {
		return new OAuthTokenStatusRecord(ownerId, serviceId, OAuthTokenRecord.Status.ACTIVE, "v1", true, "Bearer",
				"orders.read", NOW.plusSeconds(3600), refreshExpiresAt, null, 0L, lastRefreshedAt, lastRefreshedAt, 0,
				null, leaseUntil);
	}

	private static ApiLinkProperties propertiesWith(boolean globalEnabled,
			Map<String, ApiLinkProperties.ServiceConfig> services) {
		return new ApiLinkProperties(1,
				new ApiLinkProperties.SecurityProperties(List.of("m".repeat(32)), List.of("a".repeat(32)), 65536,
						List.of()),
				new ApiLinkProperties.OAuthProperties(true, "https://apilink.example.com", 300, 30, "v1",
						Map.of("v1", AES_KEY_V1), new ApiLinkProperties.BackgroundRefreshProperties(globalEnabled)),
				ApiLinkProperties.DefaultsProperties.standard(), services);
	}

	private static ApiLinkProperties.ServiceConfig serviceConfig(String serviceId, Boolean backgroundRefreshEnabled,
			Integer keepAliveHours) {
		return new ApiLinkProperties.ServiceConfig("classpath:specs/local-mock-commerce-oas30.yaml",
				"e1aaf788e85cc2f8d6ff5dc9e4441338c07ff3b7c5ab96a097e40bf397b723f8",
				"https://api." + serviceId + ".example.com",
				List.of("api." + serviceId + ".example.com", "auth." + serviceId + ".example.com"), 3000, 15000,
				new ApiLinkProperties.AuthConfig("oauth2-authorization-code",
						"https://auth." + serviceId + ".example.com/oauth/authorize",
						"https://auth." + serviceId + ".example.com/oauth/token", "client-id", "client-secret",
						"client_secret_basic", List.of("orders.read"), " ", true, 60, Map.of(), Map.of(), null, null,
						null, backgroundRefreshEnabled, keepAliveHours),
				new ApiLinkProperties.ExposeConfig(List.of("listOrders"), List.of(), List.of()));
	}

}
