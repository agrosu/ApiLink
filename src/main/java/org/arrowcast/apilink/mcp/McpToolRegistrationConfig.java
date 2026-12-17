package org.arrowcast.apilink.mcp;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import io.modelcontextprotocol.common.McpTransportContext;
import io.modelcontextprotocol.server.McpServer;
import io.modelcontextprotocol.server.McpStatelessServerFeatures;
import io.modelcontextprotocol.spec.McpSchema;
import jakarta.servlet.http.HttpServletRequest;
import org.arrowcast.apilink.connector.openapi.OpenApiConnector;
import org.arrowcast.apilink.gateway.InvocationResult;
import org.arrowcast.apilink.gateway.ToolInvocationPipeline;
import org.arrowcast.apilink.security.McpRequestGuardFilter;
import org.arrowcast.apilink.spi.ApiLinkException;
import org.arrowcast.apilink.spi.ExecutionContext;
import org.arrowcast.apilink.spi.ToolCall;
import org.arrowcast.apilink.spi.ToolDefinition;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.ai.mcp.customizer.McpServerCustomizer;
import org.springframework.ai.mcp.server.webmvc.transport.WebMvcStatelessServerTransport;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import tools.jackson.databind.ObjectMapper;

/**
 * Registers the stateless MCP WebMVC transport context extractor and dynamically compiled
 * {@link McpStatelessServerFeatures.SyncToolSpecification} definitions backed by
 * {@link ToolInvocationPipeline}.
 */
@Configuration(proxyBeanMethods = false)
public class McpToolRegistrationConfig {

    public static final String CTX_CORRELATION_ID = "correlationId";
    public static final String CTX_MCP_REQUEST_ID = "mcpRequestId";

    private static final Logger log = LoggerFactory.getLogger(McpToolRegistrationConfig.class);

    @Bean
    public McpServerCustomizer<WebMvcStatelessServerTransport.Builder> mcpTransportContextCustomizer() {
        return builder -> builder.contextExtractor(serverRequest -> {
            HttpServletRequest servletRequest = serverRequest.servletRequest();
            String correlationId = stringAttr(servletRequest, McpRequestGuardFilter.ATTR_CORRELATION_ID);
            String mcpRequestId = stringAttr(servletRequest, McpRequestGuardFilter.ATTR_MCP_REQUEST_ID);

            Map<String, Object> values = new LinkedHashMap<>();
            values.put(CTX_CORRELATION_ID, correlationId.isEmpty() ? UUID.randomUUID().toString() : correlationId);
            values.put(CTX_MCP_REQUEST_ID, mcpRequestId);
            return McpTransportContext.create(values);
        });
    }

    /**
     * Delegates JSON Schema validation to {@link ToolInvocationPipeline} so schema violations
     * emit structured {@code TOOL_DENIED} audit events and standardized {@code INVALID_ARGUMENTS}
     * JSON payloads instead of SDK plain-text errors.
     */
    @Bean
    public McpServerCustomizer<McpServer.StatelessSyncSpecification> mcpStatelessSyncServerCustomizer() {
        return spec -> spec
                .validateToolInputs(false)
                .capabilities(HANDSHAKE_CAPABILITIES);
    }

    /** Capabilities advertised in the {@code initialize} handshake (overrides auto-configured defaults). */
    static final McpSchema.ServerCapabilities HANDSHAKE_CAPABILITIES = McpSchema.ServerCapabilities.builder()
            .completions()
            .prompts(false)
            .resources(false, true)
            .tools(true)
            .build();

    @Bean
    public List<McpStatelessServerFeatures.SyncToolSpecification> apiLinkMcpToolSpecifications(
            OpenApiConnector openApiConnector,
            ToolInvocationPipeline pipeline,
            ObjectMapper objectMapper
    ) {
        List<McpStatelessServerFeatures.SyncToolSpecification> specs = new ArrayList<>();
        for (ToolDefinition def : openApiConnector.listTools()) {
            McpSchema.Tool mcpTool = McpSchema.Tool.builder(def.toolName(), def.inputJsonSchema())
                    .description(def.description())
                    .build();

            McpStatelessServerFeatures.SyncToolSpecification spec =
                    new McpStatelessServerFeatures.SyncToolSpecification(
                            mcpTool,
                            (transportContext, request) -> executeTool(def, transportContext, request, pipeline, objectMapper)
                    );
            specs.add(spec);
        }
        return List.copyOf(specs);
    }

    private static McpSchema.CallToolResult executeTool(
            ToolDefinition definition,
            McpTransportContext transportContext,
            McpSchema.CallToolRequest request,
            ToolInvocationPipeline pipeline,
            ObjectMapper objectMapper
    ) {
        String correlationId = contextString(transportContext, CTX_CORRELATION_ID);
        if (correlationId.isEmpty()) {
            correlationId = UUID.randomUUID().toString();
        }
        String mcpRequestId = contextString(transportContext, CTX_MCP_REQUEST_ID);

        ExecutionContext context = new ExecutionContext(
                "default",
                "MCP_CLIENT",
                "runtime-token",
                correlationId,
                mcpRequestId,
                UUID.randomUUID().toString()
        );

        Map<String, Object> arguments = request != null && request.arguments() != null
                ? request.arguments()
                : Map.of();

        ToolCall call = new ToolCall(definition.toolName(), definition.serviceId(), arguments, context);
        InvocationResult result;
        try {
            result = pipeline.invoke(call);
        } catch (RuntimeException ex) {
            log.atWarn()
                    .addKeyValue("tool_name", definition.toolName())
                    .addKeyValue("correlation_id", correlationId)
                    .log("Unexpected runtime error escaped ToolInvocationPipeline; failing closed");
            result = new InvocationResult.Denied(
                    ApiLinkException.ErrorCode.UPSTREAM_ERROR,
                    "Tool execution failed unexpectedly",
                    true,
                    null
            );
        }

        return switch (result) {
            case InvocationResult.Completed completed -> McpSchema.CallToolResult.builder()
                    .addTextContent(completed.jsonBody())
                    .isError(false)
                    .build();
            case InvocationResult.Denied denied -> McpSchema.CallToolResult.builder()
                    .addTextContent(formatErrorJson(denied, objectMapper))
                    .isError(true)
                    .build();
        };
    }

    private static String formatErrorJson(InvocationResult.Denied denied, ObjectMapper objectMapper) {
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("code", denied.code().name());
        payload.put("message", denied.message());
        payload.put("retryable", denied.retryable());
        if (denied.retryAfterSeconds() != null) {
            payload.put("retryAfterSeconds", denied.retryAfterSeconds());
        }
        return objectMapper.writeValueAsString(payload);
    }

    private static String stringAttr(HttpServletRequest request, String attrName) {
        Object value = request.getAttribute(attrName);
        return value instanceof String s ? s : "";
    }

    private static String contextString(McpTransportContext context, String key) {
        if (context == null) {
            return "";
        }
        Object value = context.get(key);
        return value instanceof String s ? s : "";
    }
}
