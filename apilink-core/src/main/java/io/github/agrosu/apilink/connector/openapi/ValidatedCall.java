package io.github.agrosu.apilink.connector.openapi;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

import io.github.agrosu.apilink.spi.ExecutionContext;
import org.jspecify.annotations.Nullable;

public record ValidatedCall(String serviceId, String operationId, String toolName, Map<String, String> pathParams,
		Map<String, List<String>> queryParams, Map<String, String> allowlistedHeaders, byte[] canonicalBodyBytes,
		@Nullable String bodyContentType, ExecutionContext context, @Nullable OpenApiOperationSpec operation) {

	public ValidatedCall(String serviceId, String operationId, String toolName, Map<String, String> pathParams,
			Map<String, List<String>> queryParams, Map<String, String> allowlistedHeaders, byte[] canonicalBodyBytes,
			@Nullable String bodyContentType, ExecutionContext context) {
		this(serviceId, operationId, toolName, pathParams, queryParams, allowlistedHeaders, canonicalBodyBytes,
				bodyContentType, context, null);
	}

	public ValidatedCall {
		if (serviceId == null || serviceId.isBlank()) {
			throw new IllegalArgumentException("serviceId must not be blank");
		}
		if (operationId == null || operationId.isBlank()) {
			throw new IllegalArgumentException("operationId must not be blank");
		}
		if (toolName == null || toolName.isBlank()) {
			throw new IllegalArgumentException("toolName must not be blank");
		}
		pathParams = Collections.unmodifiableMap(new LinkedHashMap<>(pathParams));
		Map<String, List<String>> queryCopy = new LinkedHashMap<>();
		queryParams.forEach((name, values) -> queryCopy.put(name, List.copyOf(values)));
		queryParams = Collections.unmodifiableMap(queryCopy);
		allowlistedHeaders = Collections.unmodifiableMap(new LinkedHashMap<>(allowlistedHeaders));
		canonicalBodyBytes = canonicalBodyBytes == null ? new byte[0] : canonicalBodyBytes.clone();
		Objects.requireNonNull(context, "context must not be null");
	}

	@Override
	public byte[] canonicalBodyBytes() {
		return canonicalBodyBytes.clone();
	}
}
