package io.github.agrosu.apilink.connector.openapi;

import java.util.Objects;
import java.util.regex.Pattern;

public record ServiceConfig(String expectedSha256Hex, int maxSpecBytes, boolean readOnlyDefault) {

	private static final Pattern SHA256_HEX_PATTERN = Pattern.compile("^[0-9a-fA-F]{64}$");

	public ServiceConfig {
		Objects.requireNonNull(expectedSha256Hex, "expectedSha256Hex must not be null");
		if (!SHA256_HEX_PATTERN.matcher(expectedSha256Hex).matches()) {
			throw new IllegalArgumentException("expectedSha256Hex must be 64 hexadecimal characters");
		}
		if (maxSpecBytes <= 0 || maxSpecBytes > OpenApiCatalogLoader.MAX_SPEC_CODE_POINTS) {
			throw new IllegalArgumentException(
					"maxSpecBytes must be between 1 and " + OpenApiCatalogLoader.MAX_SPEC_CODE_POINTS);
		}
	}
}
