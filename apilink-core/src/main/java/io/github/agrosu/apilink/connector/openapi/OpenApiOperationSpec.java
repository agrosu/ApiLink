package io.github.agrosu.apilink.connector.openapi;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;

import io.github.agrosu.apilink.spi.ActionType;
import io.github.agrosu.apilink.spi.ToolDefinition;

/**
 * Immutable compiled representation of a single active OpenAPI 3.x operation exposed as
 * an MCP tool.
 */
public record OpenApiOperationSpec(String operationId, String toolName, String serviceId, String summary,
		String description, String httpMethod, String pathTemplate, ActionType actionType,
		List<OpenApiParameterSpec> parameters, String requestBodyContentType, boolean requestBodyRequired,
		Map<String, Object> inputJsonSchema, Map<String, Object> validationJsonSchema) {

	public OpenApiOperationSpec(String operationId, String toolName, String serviceId, String summary,
			String description, String httpMethod, String pathTemplate, ActionType actionType,
			List<OpenApiParameterSpec> parameters, String requestBodyContentType, boolean requestBodyRequired,
			Map<String, Object> inputJsonSchema) {
		this(operationId, toolName, serviceId, summary, description, httpMethod, pathTemplate, actionType, parameters,
				requestBodyContentType, requestBodyRequired, inputJsonSchema, inputJsonSchema);
	}

	public OpenApiOperationSpec {
		operationId = operationId == null ? "" : operationId.trim();
		summary = summary == null ? "" : summary;
		if (toolName == null || toolName.isBlank()) {
			throw new IllegalArgumentException("toolName must not be blank");
		}
		if (serviceId == null || serviceId.isBlank()) {
			throw new IllegalArgumentException("serviceId must not be blank");
		}
		description = description == null ? "" : description;
		if (httpMethod == null || httpMethod.isBlank()) {
			throw new IllegalArgumentException("httpMethod must not be blank");
		}
		httpMethod = httpMethod.trim().toUpperCase(Locale.ROOT);
		if (pathTemplate == null || pathTemplate.isBlank()) {
			throw new IllegalArgumentException("pathTemplate must not be blank");
		}
		Objects.requireNonNull(actionType, "actionType must not be null");
		parameters = parameters == null ? List.of() : List.copyOf(parameters);
		inputJsonSchema = inputJsonSchema == null ? Map.of("type", "object", "properties", Map.of())
				: Collections.unmodifiableMap(new LinkedHashMap<>(inputJsonSchema));
		validationJsonSchema = validationJsonSchema == null ? inputJsonSchema
				: Collections.unmodifiableMap(new LinkedHashMap<>(validationJsonSchema));
	}

	public OpenApiOperationSpec(String toolName, String serviceId, String description, String httpMethod,
			String pathTemplate, ActionType actionType, List<OpenApiParameterSpec> parameters,
			String requestBodyContentType, boolean requestBodyRequired, Map<String, Object> inputJsonSchema) {
		this("", toolName, serviceId, description, description, httpMethod, pathTemplate, actionType, parameters,
				requestBodyContentType, requestBodyRequired, inputJsonSchema);
	}

	public String method() {
		return httpMethod;
	}

	String invocationIdentity() {
		return operationId.isEmpty() ? httpMethod + " " + pathTemplate : operationId;
	}

	public ToolDefinition toToolDefinition() {
		return new ToolDefinition(toolName, serviceId, description, actionType, inputJsonSchema);
	}
}
