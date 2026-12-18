package io.github.agrosu.apilink.gateway;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.agrosu.apilink.spi.ActionType;
import io.github.agrosu.apilink.spi.ExecutionContext;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

class AuditLoggerWiringTest {

	private static final ExecutionContext CTX = new ExecutionContext("default", "MCP_CLIENT", "test-actor", "corr-1",
			"mcp-1", "req-1");

	@Test
	void startsWithFallbackSimpleMeterRegistryWhenNoMeterRegistryBeanIsPresent() {
		new ApplicationContextRunner().withBean(AuditLogger.class).run(context -> {
			assertThat(context).hasNotFailed();
			assertThat(context).hasSingleBean(AuditLogger.class);
			AuditLogger logger = context.getBean(AuditLogger.class);
			logger.logToolResult(CTX, "shop", "shop__listOrders", "/orders", ActionType.READ, "GET", "SUCCESS", "up-1",
					200, 10L, 5L, 0, false, 128);
		});
	}

	@Test
	void usesProvidedMeterRegistryBeanWhenPresent() {
		SimpleMeterRegistry customRegistry = new SimpleMeterRegistry();
		new ApplicationContextRunner().withBean(MeterRegistry.class, () -> customRegistry)
			.withBean(AuditLogger.class)
			.run(context -> {
				assertThat(context).hasNotFailed();
				AuditLogger logger = context.getBean(AuditLogger.class);
				logger.logToolResult(CTX, "shop", "shop__listOrders", "/orders", ActionType.READ, "GET", "SUCCESS",
						"up-1", 200, 10L, 5L, 0, false, 128);
				assertThat(customRegistry
					.counter(AuditLogger.METRIC_TOOL_CALLS, "tool", "shop__listOrders", "method", "GET", "outcome",
							"SUCCESS")
					.count()).isEqualTo(1.0);
			});
	}

}
