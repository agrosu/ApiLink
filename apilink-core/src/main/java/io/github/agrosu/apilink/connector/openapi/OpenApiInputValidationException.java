package io.github.agrosu.apilink.connector.openapi;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

public class OpenApiInputValidationException extends IllegalArgumentException {

	private final Map<String, List<String>> violations;

	public OpenApiInputValidationException(Map<String, List<String>> violations) {
		super("Invalid tool arguments: " + violations);
		Map<String, List<String>> copy = new LinkedHashMap<>();
		violations.forEach((field, messages) -> copy.put(field, List.copyOf(messages)));
		this.violations = Collections.unmodifiableMap(copy);
	}

	public Map<String, List<String>> violations() {
		return violations;
	}

}
