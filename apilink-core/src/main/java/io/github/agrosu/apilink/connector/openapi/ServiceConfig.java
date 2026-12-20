package io.github.agrosu.apilink.connector.openapi;

import java.util.Objects;

public record ServiceConfig(String expectedSha256Hex, int maxSpecBytes, boolean readOnlyDefault) {

	public ServiceConfig {
		Objects.requireNonNull(expectedSha256Hex, "expectedSha256Hex must not be null");
		if (!expectedSha256Hex.matches("[0-9a-fA-F]{64}")) {
			throw new IllegalArgumentException("expectedSha256Hex must be 64 hexadecimal characters");
		}
		if (maxSpecBytes <= 0 || maxSpecBytes > OpenApiCatalogLoader.MAX_SPEC_CODE_POINTS) {
			throw new IllegalArgumentException(
					"maxSpecBytes must be between 1 and " + OpenApiCatalogLoader.MAX_SPEC_CODE_POINTS);
		}
	}
}
