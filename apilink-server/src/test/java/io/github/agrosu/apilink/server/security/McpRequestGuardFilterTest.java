package io.github.agrosu.apilink.server.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

import io.github.agrosu.apilink.gateway.AuditLogger;
import io.github.agrosu.apilink.mcp.McpRequestAttributes;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import jakarta.servlet.ServletInputStream;
import jakarta.servlet.http.HttpServletRequest;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpHeaders;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import tools.jackson.databind.ObjectMapper;

class McpRequestGuardFilterTest {

	private final ObjectMapper objectMapper = new ObjectMapper();

	private final AuditLogger auditLogger = new AuditLogger(new SimpleMeterRegistry());

	@Test
	void rejectsNonPositiveMaxRequestBytes() {
		assertThatThrownBy(() -> new McpRequestGuardFilter(0, List.of(), objectMapper, auditLogger))
			.isInstanceOf(IllegalArgumentException.class);
	}

	@Test
	void rejectsDeclaredOversizedAndChunkedOversizedBodiesWith413() throws Exception {
		McpRequestGuardFilter filter = new McpRequestGuardFilter(16, List.of(), objectMapper, auditLogger);

		MockHttpServletRequest declaredTooBig = new MockHttpServletRequest("POST", "/mcp");
		declaredTooBig.setContent("0123456789abcdefX".getBytes(StandardCharsets.UTF_8));
		MockHttpServletResponse declaredRes = new MockHttpServletResponse();
		filter.doFilter(declaredTooBig, declaredRes, (req, res) -> {
		});
		assertThat(declaredRes.getStatus()).isEqualTo(413);

		MockHttpServletRequest chunkedTooBig = new MockHttpServletRequest("POST", "/mcp") {
			@Override
			public long getContentLengthLong() {
				return -1L;
			}
		};
		chunkedTooBig.setContent("0123456789abcdefX".getBytes(StandardCharsets.UTF_8));
		MockHttpServletResponse chunkedRes = new MockHttpServletResponse();
		filter.doFilter(chunkedTooBig, chunkedRes, (req, res) -> {
		});
		assertThat(chunkedRes.getStatus()).isEqualTo(413);
	}

	@Test
	void extractsJsonRpcAttributesAndExposesReusableCachedBodyStreamAndReader() throws Exception {
		McpRequestGuardFilter filter = new McpRequestGuardFilter(1024, List.of("https://ok.example.com"), objectMapper,
				auditLogger);
		byte[] payload = "{\"jsonrpc\":\"2.0\",\"id\":\"rpc-1\",\"method\":\"tools/call\",\"params\":{\"name\":\"shop__listOrders\"}}"
			.getBytes(StandardCharsets.UTF_8);

		MockHttpServletRequest req = new MockHttpServletRequest("POST", "/mcp");
		req.addHeader(HttpHeaders.ORIGIN, "https://ok.example.com");
		req.addHeader("X-Correlation-Id", "corr-99");
		req.setContent(payload);
		MockHttpServletResponse res = new MockHttpServletResponse();

		AtomicReference<HttpServletRequest> captured = new AtomicReference<>();
		filter.doFilter(req, res, (r, s) -> captured.set((HttpServletRequest) r));

		HttpServletRequest wrapped = captured.get();
		assertThat(wrapped.getAttribute(McpRequestAttributes.ATTR_CORRELATION_ID)).isEqualTo("corr-99");
		assertThat(wrapped.getAttribute(McpRequestAttributes.ATTR_MCP_REQUEST_ID)).isEqualTo("rpc-1");
		assertThat(wrapped.getAttribute(McpRequestAttributes.ATTR_MCP_METHOD)).isEqualTo("tools/call");
		assertThat(wrapped.getAttribute(McpRequestAttributes.ATTR_MCP_TOOL_NAME)).isEqualTo("shop__listOrders");
		assertThat(wrapped.getContentLength()).isEqualTo(payload.length);
		assertThat(wrapped.getContentLengthLong()).isEqualTo(payload.length);

		ServletInputStream in = wrapped.getInputStream();
		assertThat(in.isReady()).isTrue();
		assertThat(in.isFinished()).isFalse();
		in.setReadListener(null);
		assertThat(in.read()).isEqualTo('{');
		byte[] rest = new byte[payload.length];
		int read = in.read(rest, 0, rest.length);
		assertThat(read).isEqualTo(payload.length - 1);
		assertThat(in.isFinished()).isTrue();
		assertThat(wrapped.getReader().readLine()).startsWith("{\"jsonrpc\"");
	}

	@Test
	void ignoresEmptyNonObjectAndMalformedJsonBodiesAndDelegatesCorrelationId() throws Exception {
		McpRequestGuardFilter filter = new McpRequestGuardFilter(1024, List.of(), objectMapper, auditLogger);

		for (String body : List.of("", "[]", "{bad-json")) {
			MockHttpServletRequest req = new MockHttpServletRequest("POST", "/mcp");
			req.setContent(body.getBytes(StandardCharsets.UTF_8));
			MockHttpServletResponse res = new MockHttpServletResponse();
			filter.doFilter(req, res, (r, s) -> {
				assertThat(r.getAttribute(McpRequestAttributes.ATTR_MCP_METHOD)).isNull();
			});
			assertThat(res.getStatus()).isEqualTo(200);
		}
		assertThat(McpRequestGuardFilter.resolveCorrelationId(null)).hasSize(36);
	}

}
