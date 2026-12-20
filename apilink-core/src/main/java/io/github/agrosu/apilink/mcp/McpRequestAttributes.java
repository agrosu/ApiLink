package io.github.agrosu.apilink.mcp;

/**
 * Shared HTTP servlet request attribute keys propagated between request guard/audit
 * filters and {@link McpToolRegistrationConfig}'s transport context extractor.
 */
public final class McpRequestAttributes {

	public static final String ATTR_CORRELATION_ID = "apilink.correlationId";

	public static final String ATTR_MCP_REQUEST_ID = "apilink.mcpRequestId";

	public static final String ATTR_MCP_METHOD = "apilink.mcpMethod";

	public static final String ATTR_MCP_TOOL_NAME = "apilink.mcpToolName";

	private McpRequestAttributes() {
	}

}
