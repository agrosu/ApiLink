package io.github.agrosu.apilink.connector.openapi;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

public record CompiledService(Map<String, OpenApiOperationSpec> byOperationId,
		Map<String, OpenApiOperationSpec> byToolName) {

	public CompiledService {
		Objects.requireNonNull(byOperationId, "byOperationId must not be null");
		Objects.requireNonNull(byToolName, "byToolName must not be null");
		byOperationId = Collections.unmodifiableMap(new LinkedHashMap<>(byOperationId));
		byToolName = Collections.unmodifiableMap(new LinkedHashMap<>(byToolName));
	}
}
