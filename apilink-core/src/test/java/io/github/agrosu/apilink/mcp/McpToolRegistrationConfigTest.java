package io.github.agrosu.apilink.mcp;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.util.List;
import java.util.Map;

import io.github.agrosu.apilink.connector.openapi.OpenApiConnector;
import io.github.agrosu.apilink.gateway.InvocationResult;
import io.github.agrosu.apilink.gateway.ToolInvocationPipeline;
import io.github.agrosu.apilink.spi.ActionType;
import io.github.agrosu.apilink.spi.ApiLinkException;
import io.github.agrosu.apilink.spi.ExecutionContext;
import io.github.agrosu.apilink.spi.ToolCall;
import io.github.agrosu.apilink.spi.ToolDefinition;
import io.modelcontextprotocol.common.McpTransportContext;
import io.modelcontextprotocol.server.McpServer;
import io.modelcontextprotocol.server.McpStatelessServerFeatures;
import io.modelcontextprotocol.spec.McpSchema;
import org.springframework.ai.mcp.server.webmvc.transport.WebMvcStatelessServerTransport;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.web.servlet.function.ServerRequest;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.boot.test.context.FilteredClassLoader;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.context.annotation.ComponentScan;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Import;
import tools.jackson.databind.ObjectMapper;

class McpToolRegistrationConfigTest {

	@Test
	void subclassCanOverrideResolveExecutionContextForMultiTenantIdentity() {
		McpToolRegistrationConfig customConfig = new McpToolRegistrationConfig() {
			@Override
			protected ExecutionContext resolveExecutionContext(McpTransportContext transportContext,
					McpSchema.CallToolRequest request) {
				return new ExecutionContext("tenant-42", "ENTERPRISE_USER", "user-alice", "corr-123", "mcp-99",
						"req-abc");
			}
		};

		OpenApiConnector connector = mock(OpenApiConnector.class);
		ToolDefinition def = new ToolDefinition("shop__listOrders", "shop", "List orders", ActionType.READ,
				Map.of("type", "object", "properties", Map.of()));
		when(connector.listTools()).thenReturn(List.of(def));

		ToolInvocationPipeline pipeline = mock(ToolInvocationPipeline.class);
		when(pipeline.invoke(any())).thenReturn(new InvocationResult.Completed("{\"ok\":true}", false, 200));

		List<McpStatelessServerFeatures.SyncToolSpecification> specs = customConfig
			.apiLinkMcpToolSpecifications(connector, pipeline, new ObjectMapper());
		assertThat(specs).hasSize(1);

		McpSchema.CallToolResult result = specs.getFirst()
			.callHandler()
			.apply(McpTransportContext.create(Map.of()),
					McpSchema.CallToolRequest.builder("shop__listOrders").arguments(Map.of()).build());

		assertThat(result.isError()).isFalse();
		ArgumentCaptor<ToolCall> callCaptor = ArgumentCaptor.forClass(ToolCall.class);
		verify(pipeline).invoke(callCaptor.capture());
		ExecutionContext captured = callCaptor.getValue().context();
		assertThat(captured.ownerId()).isEqualTo("tenant-42");
		assertThat(captured.actorType()).isEqualTo("ENTERPRISE_USER");
		assertThat(captured.actorId()).isEqualTo("user-alice");
		assertThat(captured.correlationId()).isEqualTo("corr-123");
	}

	@Test
	void skipsMcpToolRegistrationConfigWithoutErrorsWhenOptionalMcpStarterIsAbsent() {
		new ApplicationContextRunner()
			.withClassLoader(
					new FilteredClassLoader("org.springframework.ai.mcp", "io.modelcontextprotocol", "jakarta.servlet"))
			.withUserConfiguration(ConsumerImportingMcpConfig.class)
			.run(context -> {
				assertThat(context).hasNotFailed();
				assertThat(context).doesNotHaveBean(McpToolRegistrationConfig.class);
			});
	}

	@Test
	void skipsMcpToolRegistrationConfigWhenComponentScanningWithoutOptionalMcpStarter() {
		new ApplicationContextRunner()
			.withClassLoader(
					new FilteredClassLoader("org.springframework.ai.mcp", "io.modelcontextprotocol", "jakarta.servlet"))
			.withUserConfiguration(ConsumerScanningMcpPackageConfig.class)
			.run(context -> {
				assertThat(context).hasNotFailed();
				assertThat(context).doesNotHaveBean(McpToolRegistrationConfig.class);
			});
	}

	@Test
	void transportContextCustomizerExtractsAttributesAndGeneratesFallbackCorrelationId() {
		McpToolRegistrationConfig config = new McpToolRegistrationConfig();
		WebMvcStatelessServerTransport.Builder builder = mock(WebMvcStatelessServerTransport.Builder.class);
		@SuppressWarnings("unchecked")
		ArgumentCaptor<io.modelcontextprotocol.server.McpTransportContextExtractor<ServerRequest>> extractorCaptor = ArgumentCaptor
			.forClass(io.modelcontextprotocol.server.McpTransportContextExtractor.class);
		when(builder.contextExtractor(extractorCaptor.capture())).thenReturn(builder);

		config.mcpTransportContextCustomizer().customize(builder);

		ServerRequest serverRequest = mock(ServerRequest.class);
		MockHttpServletRequest servletReq = new MockHttpServletRequest();
		servletReq.setAttribute(McpRequestAttributes.ATTR_CORRELATION_ID, "corr-42");
		servletReq.setAttribute(McpRequestAttributes.ATTR_MCP_REQUEST_ID, "rpc-7");
		when(serverRequest.servletRequest()).thenReturn(servletReq);

		McpTransportContext ctx = extractorCaptor.getValue().extract(serverRequest);
		assertThat(ctx.get(McpToolRegistrationConfig.CTX_CORRELATION_ID)).isEqualTo("corr-42");
		assertThat(ctx.get(McpToolRegistrationConfig.CTX_MCP_REQUEST_ID)).isEqualTo("rpc-7");

		MockHttpServletRequest blankReq = new MockHttpServletRequest();
		when(serverRequest.servletRequest()).thenReturn(blankReq);
		McpTransportContext fallbackCtx = extractorCaptor.getValue().extract(serverRequest);
		assertThat((String) fallbackCtx.get(McpToolRegistrationConfig.CTX_CORRELATION_ID)).hasSize(36);
	}

	@Test
	void statelessSyncServerCustomizerDisablesSdkInputValidationAndSetsCapabilities() {
		McpToolRegistrationConfig config = new McpToolRegistrationConfig();
		McpServer.StatelessSyncSpecification spec = mock(McpServer.StatelessSyncSpecification.class);
		when(spec.validateToolInputs(false)).thenReturn(spec);
		when(spec.capabilities(McpToolRegistrationConfig.HANDSHAKE_CAPABILITIES)).thenReturn(spec);

		config.mcpStatelessSyncServerCustomizer().customize(spec);

		verify(spec).validateToolInputs(false);
		verify(spec).capabilities(McpToolRegistrationConfig.HANDSHAKE_CAPABILITIES);
	}

	@Test
	void executeToolFormatsDeniedWithAndWithoutRetryAfterAndFailsClosedOnRuntimeException() {
		McpToolRegistrationConfig config = new McpToolRegistrationConfig();
		OpenApiConnector connector = mock(OpenApiConnector.class);
		ToolDefinition def = new ToolDefinition("shop__listOrders", "shop", "List orders", ActionType.READ,
				Map.of("type", "object", "properties", Map.of()));
		when(connector.listTools()).thenReturn(List.of(def));

		ToolInvocationPipeline pipeline = mock(ToolInvocationPipeline.class);
		List<McpStatelessServerFeatures.SyncToolSpecification> specs = config.apiLinkMcpToolSpecifications(connector,
				pipeline, new ObjectMapper());
		McpSchema.CallToolRequest req = McpSchema.CallToolRequest.builder("shop__listOrders")
			.arguments(Map.of())
			.build();

		when(pipeline.invoke(any()))
			.thenReturn(new InvocationResult.Denied(ApiLinkException.ErrorCode.RATE_LIMITED, "slow down", true, 30L));
		McpSchema.CallToolResult rateLimited = specs.getFirst().callHandler().apply(null, req);
		assertThat(rateLimited.isError()).isTrue();
		assertThat(((McpSchema.TextContent) rateLimited.content().getFirst()).text())
			.contains("\"retryAfterSeconds\":30");

		when(pipeline.invoke(any())).thenThrow(new IllegalStateException("boom"));
		McpSchema.CallToolResult crashed = specs.getFirst()
			.callHandler()
			.apply(McpTransportContext.create(Map.of()), req);
		assertThat(crashed.isError()).isTrue();
		assertThat(((McpSchema.TextContent) crashed.content().getFirst()).text()).contains("UPSTREAM_ERROR")
			.doesNotContain("boom")
			.doesNotContain("retryAfterSeconds");
	}

	@Configuration(proxyBeanMethods = false)
	@Import(McpToolRegistrationConfig.class)
	static class ConsumerImportingMcpConfig {

	}

	@Configuration(proxyBeanMethods = false)
	@ComponentScan("io.github.agrosu.apilink.mcp")
	static class ConsumerScanningMcpPackageConfig {

	}

}
