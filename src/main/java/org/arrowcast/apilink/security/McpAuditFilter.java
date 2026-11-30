package org.arrowcast.apilink.security;

import java.io.IOException;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.arrowcast.apilink.connector.openapi.OpenApiConnector;
import org.arrowcast.apilink.gateway.AuditLogger;
import org.arrowcast.apilink.spi.ExecutionContext;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Non-{@code @Component} audit filter instantiated inside {@link SecurityConfig} after
 * {@link McpRequestGuardFilter} on {@code /mcp/**}. Emits a structured {@code TOOL_DENIED}
 * audit event whenever a {@code tools/call} request targets an unknown or disabled tool
 * rejected directly by Spring AI before reaching {@code ToolInvocationPipeline}, without
 * double-logging active tool calls.
 */
public final class McpAuditFilter extends OncePerRequestFilter {

    private static final String METHOD_TOOLS_CALL = "tools/call";

    private final OpenApiConnector openApiConnector;
    private final AuditLogger auditLogger;

    public McpAuditFilter(OpenApiConnector openApiConnector, AuditLogger auditLogger) {
        this.openApiConnector = Objects.requireNonNull(openApiConnector, "openApiConnector must not be null");
        this.auditLogger = Objects.requireNonNull(auditLogger, "auditLogger must not be null");
    }

    @Override
    protected void doFilterInternal(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain filterChain
    ) throws ServletException, IOException {
        long startNanos = System.nanoTime();
        try {
            filterChain.doFilter(request, response);
        } finally {
            Object methodAttr = request.getAttribute(McpRequestGuardFilter.ATTR_MCP_METHOD);
            if (METHOD_TOOLS_CALL.equals(methodAttr)) {
                String toolName = stringAttr(request, McpRequestGuardFilter.ATTR_MCP_TOOL_NAME);
                Set<String> activeTools = openApiConnector.activeToolNames();
                if (toolName.isEmpty() || !activeTools.contains(toolName)) {
                    String correlationId = stringAttr(request, McpRequestGuardFilter.ATTR_CORRELATION_ID);
                    String mcpRequestId = stringAttr(request, McpRequestGuardFilter.ATTR_MCP_REQUEST_ID);
                    ExecutionContext ctx = new ExecutionContext(
                            "default",
                            "MCP_CLIENT",
                            "runtime-token",
                            correlationId.isEmpty() ? UUID.randomUUID().toString() : correlationId,
                            mcpRequestId,
                            UUID.randomUUID().toString()
                    );
                    long elapsedMs = Math.max(0L, (System.nanoTime() - startNanos) / 1_000_000L);
                    auditLogger.logToolDenied(ctx, "", toolName, "", "", "UNKNOWN_TOOL", elapsedMs, false);
                }
            }
        }
    }

    private static String stringAttr(HttpServletRequest request, String name) {
        Object val = request.getAttribute(name);
        return val instanceof String s ? s : "";
    }
}
