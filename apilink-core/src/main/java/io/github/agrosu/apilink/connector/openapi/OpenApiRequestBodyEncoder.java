package io.github.agrosu.apilink.connector.openapi;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.StringJoiner;

import io.github.agrosu.apilink.spi.ApiLinkException;
import org.springframework.http.MediaType;
import tools.jackson.databind.ObjectMapper;

final class OpenApiRequestBodyEncoder {

	private OpenApiRequestBodyEncoder() {
	}

	static byte[] encode(String contentType, Object body, ObjectMapper mapper) {
		if (MediaType.APPLICATION_JSON_VALUE.equals(contentType)
				|| OpenApiCatalogLoader.isStructuredJsonMediaType(contentType)) {
			return mapper.writeValueAsBytes(body);
		}
		if (MediaType.APPLICATION_FORM_URLENCODED_VALUE.equals(contentType)) {
			return encodeForm(body);
		}
		throw ApiLinkException.invalidArguments("Unsupported requestBody content type: " + contentType);
	}

	static byte[] encodeForm(Object body) {
		if (!(body instanceof Map<?, ?> map)) {
			throw ApiLinkException
				.invalidArguments("Request body for application/x-www-form-urlencoded must be an object");
		}
		StringJoiner pairs = new StringJoiner("&");
		map.forEach((key, value) -> {
			String field = String.valueOf(key);
			if (value instanceof List<?> list) {
				list.forEach(item -> addFormValue(pairs, field, item));
			}
			else {
				addFormValue(pairs, field, value);
			}
		});
		return pairs.toString().getBytes(StandardCharsets.UTF_8);
	}

	private static void addFormValue(StringJoiner pairs, String field, Object value) {
		if (value instanceof Map<?, ?> || value instanceof List<?>) {
			throw ApiLinkException.invalidArguments("Expected scalar value for body." + field);
		}
		if (value != null) {
			pairs.add(URLEncoder.encode(field, StandardCharsets.UTF_8) + "="
					+ URLEncoder.encode(String.valueOf(value), StandardCharsets.UTF_8));
		}
	}

}
