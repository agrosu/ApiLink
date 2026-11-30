package org.arrowcast.apilink.spi;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

/**
 * Immutable metadata describing a compiled MCP tool exposed by a connector.
 */
public record ToolDefinition(
        String toolName,
        String serviceId,
        String description,
        ActionType actionType,
        Map<String, Object> inputJsonSchema
) {

    public ToolDefinition {
        if (toolName == null || toolName.isBlank()) {
            throw new IllegalArgumentException("toolName must not be blank");
        }
        if (serviceId == null || serviceId.isBlank()) {
            throw new IllegalArgumentException("serviceId must not be blank");
        }
        description = description == null ? "" : description;
        Objects.requireNonNull(actionType, "actionType must not be null");
        inputJsonSchema = inputJsonSchema == null
                ? Map.of()
                : Collections.unmodifiableMap(new LinkedHashMap<>(inputJsonSchema));
    }
}
