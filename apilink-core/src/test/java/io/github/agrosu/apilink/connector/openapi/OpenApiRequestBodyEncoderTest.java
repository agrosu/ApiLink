package io.github.agrosu.apilink.connector.openapi;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;
import tools.jackson.databind.ObjectMapper;

import static org.assertj.core.api.Assertions.assertThat;

class OpenApiRequestBodyEncoderTest {

	private final ObjectMapper mapper = new ObjectMapper();

	@Test
	void serializesNestedVendorJson() {
		var body = Map.of("labels", List.of(Map.of("name", "a=b & π")));
		byte[] encoded = OpenApiRequestBodyEncoder.encode("application/merge-patch+json", body, mapper);

		assertThat(mapper.readTree(encoded)).isEqualTo(mapper.valueToTree(body));
	}

	@Test
	void encodesRepeatedFormKeysAndReservedCharacters() {
		var body = Map.of("label", List.of("Hello world", "a=b & π"));
		byte[] encoded = OpenApiRequestBodyEncoder.encode("application/x-www-form-urlencoded", body, mapper);

		assertThat(new String(encoded, StandardCharsets.UTF_8)).isEqualTo("label=Hello+world&label=a%3Db+%26+%CF%80");
	}

}
