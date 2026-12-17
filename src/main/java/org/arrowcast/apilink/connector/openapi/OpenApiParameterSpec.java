package org.arrowcast.apilink.connector.openapi;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;

/**
 * Immutable metadata for a single OpenAPI parameter ({@code path}, {@code query}, or {@code header})
 * after path-level and operation-level merging and selective schema compaction.
 */
public record OpenApiParameterSpec(
        String name,
        String location,
        boolean required,
        Map<String, Object> schema,
        String style,
        boolean explode
) {

    public OpenApiParameterSpec {
        if (name == null || name.isBlank()) {
            throw new IllegalArgumentException("Parameter name must not be blank");
        }
        if (location == null || location.isBlank()) {
            throw new IllegalArgumentException("Parameter location must not be blank");
        }
        location = location.trim().toLowerCase(Locale.ROOT);
        schema = schema == null
                ? Map.of("type", "string")
                : Collections.unmodifiableMap(new LinkedHashMap<>(schema));
        style = (style == null || style.isBlank())
                ? ("query".equals(location) ? "form" : "simple")
                : style.trim();
    }

    public OpenApiParameterSpec(
            String name,
            String location,
            boolean required,
            Map<String, Object> schema
    ) {
        this(
                name,
                location,
                required,
                schema,
                "query".equalsIgnoreCase(location) ? "form" : "simple",
                "query".equalsIgnoreCase(location)
        );
    }
}
