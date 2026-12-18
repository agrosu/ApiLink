package io.github.agrosu.apilink.gateway;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.agrosu.apilink.spi.ActionType;
import io.github.agrosu.apilink.spi.ExecutionContext;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import org.junit.jupiter.api.Test;

class AuditLoggerTest {

	private static final ExecutionContext CTX = new ExecutionContext("default", "MCP_CLIENT", "runtime-token", "corr-1",
			"mcp-1", "req-1");

	@Test
	void resolveCorrelationIdSanitizesControlCharsCapsLengthAndFallsBackToUuid() {
		assertThat(AuditLogger.resolveCorrelationId(null)).isNotBlank().hasSize(36);
		assertThat(AuditLogger.resolveCorrelationId("   \r\n\t\u2028\u2029  ")).isNotBlank().hasSize(36);
		assertThat(AuditLogger.resolveCorrelationId("abc\r\n123\u2028end")).isEqualTo("abc  123 end");
		assertThat(AuditLogger.resolveCorrelationId("x".repeat(200))).hasSize(128);
	}

	@Test
	void recordsToolResultMetricsIncludingNegativeUpstreamLatencyRedactionsAndRetryAfter() {
		SimpleMeterRegistry registry = new SimpleMeterRegistry();
		AuditLogger logger = new AuditLogger(registry);

		logger.logToolResult(null, "shop", "", "/orders", null, null, null, "up-1", 200, -5L, -1L, 3, true, 128, true,
				15L);

		assertThat(registry.get(AuditLogger.METRIC_TOOL_CALLS)
			.tag("tool", "_unknown")
			.tag("method", "_unknown")
			.tag("outcome", "_unknown")
			.counter()
			.count()).isEqualTo(1.0);
		assertThat(registry.find(AuditLogger.METRIC_UPSTREAM_DURATION).timer()).isNull();
		assertThat(registry.get(AuditLogger.METRIC_PII_REDACTIONS).tag("tool", "_unknown").counter().count())
			.isEqualTo(3.0);
	}

	@Test
	void recordsToolAttemptAndDeniedWithKnownAndUnknownToolTags() {
		SimpleMeterRegistry registry = new SimpleMeterRegistry();
		AuditLogger logger = new AuditLogger(registry);

		logger.logToolAttempt(CTX, "shop", "shop__createOrder", "/orders", ActionType.WRITE);
		logger.logToolAttempt(CTX, "shop", "shop__createOrder", "/orders", null);
		logger.logToolDenied(CTX, "shop", "shop__listOrders", "/orders", "GET", "RATE_LIMITED", 4L, true);
		logger.logToolDenied(CTX, "shop", "evil__tool", "", "", "UNKNOWN_TOOL", 2L, false);

		assertThat(registry.get(AuditLogger.METRIC_TOOL_CALLS)
			.tag("tool", "shop__listOrders")
			.tag("method", "GET")
			.tag("outcome", "RATE_LIMITED")
			.counter()
			.count()).isEqualTo(1.0);
		assertThat(registry.get(AuditLogger.METRIC_TOOL_CALLS)
			.tag("tool", "_unknown")
			.tag("method", "_unknown")
			.tag("outcome", "UNKNOWN_TOOL")
			.counter()
			.count()).isEqualTo(1.0);
	}

	@Test
	void recordsAllOAuthLifecycleAuditEventsAndMetrics() {
		SimpleMeterRegistry registry = new SimpleMeterRegistry();
		AuditLogger logger = new AuditLogger(registry);

		logger.logOAuthLinkStarted("default", "shop", "c1");
		logger.logOAuthLinkCompleted("default", "shop", "c2");
		logger.logOAuthLinkFailed("default", "shop", "access_denied", "c3");
		logger.logOAuthRefreshFailed("default", "shop", "timeout", false);
		logger.logOAuthRefreshFailed("default", "shop", "tx2_persistence_failed", true);
		logger.logOAuthReauthRequired("default", "shop", "invalid_grant");
		logger.logOAuthBackgroundRefresh("default", "shop", "success", null);
		logger.logOAuthBackgroundRefresh("default", "shop", "skipped", null);
		logger.logOAuthBackgroundRefresh("default", "shop", "transient_error", "upstream_503");
		logger.logOAuthKeysRotated("v2", 5, 1, 0, "c4");
		logger.logOAuthKeysRotated("v2", 3, 1, 2, "c5");
		logger.logOAuthUnlinked("default", "shop", 1, 0, "c6");
		logger.logOAuthUnlinked("default", "shop", 0, 0, "c7");

		assertThat(registry.get(AuditLogger.METRIC_OAUTH_REFRESH_PERSIST_FAILURES)
			.tag("service", "shop")
			.counter()
			.count()).isEqualTo(1.0);
		assertThat(registry.get(AuditLogger.METRIC_OAUTH_REAUTH_REQUIRED).tag("service", "shop").counter().count())
			.isEqualTo(1.0);
		assertThat(registry.get(AuditLogger.METRIC_OAUTH_BACKGROUND_REFRESH)
			.tag("service", "shop")
			.tag("outcome", "success")
			.counter()
			.count()).isEqualTo(1.0);
	}

	@Test
	void boundsAuthRejectionMetricCardinalityForUnknownReasonAndInvalidStatus() {
		SimpleMeterRegistry registry = new SimpleMeterRegistry();
		AuditLogger logger = new AuditLogger(registry);

		logger.logAuthRejected("/mcp", 401, "INVALID_MCP_TOKEN", "c1");
		logger.logAuthRejected("/mcp", 999, "ARBITRARY_CALLER_STRING", "c2");

		assertThat(registry.get(AuditLogger.METRIC_AUTH_REJECTED)
			.tag("reason", "INVALID_MCP_TOKEN")
			.tag("status", "401")
			.counter()
			.count()).isEqualTo(1.0);
		assertThat(registry.get(AuditLogger.METRIC_AUTH_REJECTED)
			.tag("reason", "_unknown")
			.tag("status", "_unknown")
			.counter()
			.count()).isEqualTo(1.0);
	}

}
