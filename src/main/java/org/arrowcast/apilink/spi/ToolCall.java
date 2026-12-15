package org.arrowcast.apilink.spi;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

/**
 * Immutable runtime invocation request passed into the gateway pipeline and connector.
 */
public record ToolCall(
        String toolName,
        String serviceId,
        Map<String, Object> arguments,
        ExecutionContext context
) {

    public ToolCall {
        if (toolName == null || toolName.isBlank()) {
            throw new IllegalArgumentException("toolName must not be blank");
        }
        if (serviceId == null || serviceId.isBlank()) {
            throw new IllegalArgumentException("serviceId must not be blank");
        }
        arguments = arguments == null
                ? Map.of()
                : Collections.unmodifiableMap(new LinkedHashMap<>(arguments));
        Objects.requireNonNull(context, "context must not be null");
    }

    @Override
    public String toString() {
        return "ToolCall[toolName=" + toolName
                + ", serviceId=" + serviceId
                + ", argumentKeys=" + arguments.keySet()
                + ", context=" + context + "]";
    }
}
