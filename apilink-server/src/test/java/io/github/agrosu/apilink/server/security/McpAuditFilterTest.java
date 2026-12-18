package io.github.agrosu.apilink.server.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.util.Set;

import io.github.agrosu.apilink.connector.openapi.OpenApiConnector;
import io.github.agrosu.apilink.gateway.AuditLogger;
import io.github.agrosu.apilink.mcp.McpRequestAttributes;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

class McpAuditFilterTest {

	@Test
	void logsUnknownToolDeniedForBlankOrUnregisteredToolsCall() throws Exception {
		OpenApiConnector connector = mock(OpenApiConnector.class);
		when(connector.activeToolNames()).thenReturn(Set.of("shop__listOrders"));
		SimpleMeterRegistry registry = new SimpleMeterRegistry();
		McpAuditFilter filter = new McpAuditFilter(connector, new AuditLogger(registry));

		MockHttpServletRequest unknownReq = new MockHttpServletRequest("POST", "/mcp");
		unknownReq.setAttribute(McpRequestAttributes.ATTR_MCP_METHOD, "tools/call");
		unknownReq.setAttribute(McpRequestAttributes.ATTR_MCP_TOOL_NAME, "shop__evil");
		filter.doFilter(unknownReq, new MockHttpServletResponse(),
				(r, s) -> assertThat(registry.get(AuditLogger.METRIC_TOOL_CALLS)
					.tag("tool", "_unknown")
					.tag("outcome", "UNKNOWN_TOOL")
					.counter()
					.count()).isEqualTo(1.0));

		MockHttpServletRequest blankReq = new MockHttpServletRequest("POST", "/mcp");
		blankReq.setAttribute(McpRequestAttributes.ATTR_MCP_METHOD, "tools/call");
		blankReq.setAttribute(McpRequestAttributes.ATTR_CORRELATION_ID, "corr-1");
		blankReq.setAttribute(McpRequestAttributes.ATTR_MCP_REQUEST_ID, "rpc-1");
		filter.doFilter(blankReq, new MockHttpServletResponse(),
				(r, s) -> assertThat(registry.get(AuditLogger.METRIC_TOOL_CALLS)
					.tag("tool", "_unknown")
					.tag("outcome", "UNKNOWN_TOOL")
					.counter()
					.count()).isEqualTo(2.0));

		assertThat(registry.get(AuditLogger.METRIC_TOOL_CALLS)
			.tag("tool", "_unknown")
			.tag("outcome", "UNKNOWN_TOOL")
			.counter()
			.count()).isEqualTo(2.0);
	}

	@Test
	void skipsAuditLoggingForActiveToolCallsAndOtherMethods() throws Exception {
		OpenApiConnector connector = mock(OpenApiConnector.class);
		when(connector.activeToolNames()).thenReturn(Set.of("shop__listOrders"));
		SimpleMeterRegistry registry = new SimpleMeterRegistry();
		McpAuditFilter filter = new McpAuditFilter(connector, new AuditLogger(registry));

		MockHttpServletRequest activeReq = new MockHttpServletRequest("POST", "/mcp");
		activeReq.setAttribute(McpRequestAttributes.ATTR_MCP_METHOD, "tools/call");
		activeReq.setAttribute(McpRequestAttributes.ATTR_MCP_TOOL_NAME, "shop__listOrders");
		filter.doFilter(activeReq, new MockHttpServletResponse(), (r, s) -> {
		});

		MockHttpServletRequest listReq = new MockHttpServletRequest("POST", "/mcp");
		listReq.setAttribute(McpRequestAttributes.ATTR_MCP_METHOD, "tools/list");
		filter.doFilter(listReq, new MockHttpServletResponse(), (r, s) -> {
		});

		assertThat(registry.find(AuditLogger.METRIC_TOOL_CALLS).counter()).isNull();
	}

}
