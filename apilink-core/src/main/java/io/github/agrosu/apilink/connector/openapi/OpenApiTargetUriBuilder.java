package io.github.agrosu.apilink.connector.openapi;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import io.github.agrosu.apilink.spi.ApiLinkException;
import org.springframework.web.util.UriUtils;

final class OpenApiTargetUriBuilder {

	private static final Pattern PATH_PLACEHOLDER = Pattern.compile("\\{([^}]+)}");

	private static final List<String> FORBIDDEN_PATH_TOKENS = List.of("..", "/", "\\", "%2f", "%2e", "%5c", "%00", "#",
			"?", "@");

	private OpenApiTargetUriBuilder() {
	}

	static URI buildTargetUri(String baseUrl, OpenApiOperationSpec spec, Map<String, Object> pathParams,
			Map<String, Object> queryParams) {
		String normalizedBase = validateAndNormalizeBaseUrl(baseUrl);
		String resolvedPath = resolvePathTemplate(spec.pathTemplate(), pathParams);

		StringBuilder fullUrl = new StringBuilder(normalizedBase).append(resolvedPath);
		String queryString = buildQueryString(spec, queryParams);
		if (!queryString.isEmpty()) {
			fullUrl.append('?').append(queryString);
		}

		String urlString = fullUrl.toString();
		if (urlString.getBytes(StandardCharsets.UTF_8).length > OpenApiConnector.MAX_TARGET_URI_BYTES) {
			throw ApiLinkException.invalidArguments("Resolved target URI exceeds maximum allowed length of "
					+ OpenApiConnector.MAX_TARGET_URI_BYTES + " bytes");
		}
		try {
			return URI.create(urlString);
		}
		catch (IllegalArgumentException ex) {
			throw ApiLinkException.invalidArguments("Resolved target URI is invalid");
		}
	}

	private static String validateAndNormalizeBaseUrl(String baseUrl) {
		if (baseUrl == null || baseUrl.isBlank()) {
			throw ApiLinkException.invalidArguments("Service base-url must not be blank");
		}
		String trimmedBase = baseUrl.trim();
		URI parsedBase;
		try {
			parsedBase = URI.create(trimmedBase);
		}
		catch (IllegalArgumentException ex) {
			throw ApiLinkException.invalidArguments("Invalid service base-url");
		}
		if (parsedBase.getRawQuery() != null || parsedBase.getRawFragment() != null) {
			throw ApiLinkException.invalidArguments("Service base-url must not contain query parameters or fragments");
		}
		return trimmedBase.endsWith("/") ? trimmedBase.substring(0, trimmedBase.length() - 1) : trimmedBase;
	}

	private static String resolvePathTemplate(String pathTemplate, Map<String, Object> pathParams) {
		String normalizedTemplate = pathTemplate.startsWith("/") ? pathTemplate : "/" + pathTemplate;
		Matcher matcher = PATH_PLACEHOLDER.matcher(normalizedTemplate);
		StringBuilder resolvedPath = new StringBuilder();
		while (matcher.find()) {
			String paramName = matcher.group(1);
			Object rawVal = pathParams.get(paramName);
			if (rawVal == null) {
				throw ApiLinkException.invalidArguments("Missing required path parameter: " + paramName);
			}
			String stringVal = stringifyScalar(rawVal, "path." + paramName);
			validatePathSegment(stringVal, "path." + paramName);
			String encoded = UriUtils.encodePathSegment(stringVal, StandardCharsets.UTF_8);
			matcher.appendReplacement(resolvedPath, Matcher.quoteReplacement(encoded));
		}
		matcher.appendTail(resolvedPath);
		if (resolvedPath.indexOf("{") >= 0 || resolvedPath.indexOf("}") >= 0) {
			throw ApiLinkException.invalidArguments("Unresolved path template placeholder in: " + pathTemplate);
		}
		return resolvedPath.toString();
	}

	private static String buildQueryString(OpenApiOperationSpec spec, Map<String, Object> queryParams) {
		if (queryParams.isEmpty()) {
			return "";
		}
		Map<String, OpenApiParameterSpec> querySpecs = indexQuerySpecs(spec);
		List<String> encodedPairs = new ArrayList<>();
		for (Map.Entry<String, Object> entry : queryParams.entrySet()) {
			String key = entry.getKey();
			Object rawVal = entry.getValue();
			if (rawVal == null) {
				continue;
			}
			if (rawVal instanceof List<?> listVal) {
				appendListQueryParam(encodedPairs, key, listVal, querySpecs.get(key));
			}
			else {
				String scalar = stringifyScalar(rawVal, "query." + key);
				validateQueryValue(scalar, "query." + key);
				encodedPairs.add(encodeQueryPair(key, scalar));
			}
		}
		return String.join("&", encodedPairs);
	}

	private static Map<String, OpenApiParameterSpec> indexQuerySpecs(OpenApiOperationSpec spec) {
		Map<String, OpenApiParameterSpec> querySpecs = new LinkedHashMap<>();
		for (OpenApiParameterSpec param : spec.parameters()) {
			if ("query".equals(param.location())) {
				querySpecs.put(param.name(), param);
			}
		}
		return querySpecs;
	}

	private static void appendListQueryParam(List<String> encodedPairs, String key, List<?> listVal,
			OpenApiParameterSpec paramSpec) {
		boolean explode = paramSpec == null || paramSpec.explode();
		if (explode) {
			for (Object item : listVal) {
				if (item != null) {
					String scalar = stringifyScalar(item, "query." + key);
					validateQueryValue(scalar, "query." + key);
					encodedPairs.add(encodeQueryPair(key, scalar));
				}
			}
			return;
		}
		List<String> encodedItems = new ArrayList<>();
		for (Object item : listVal) {
			if (item != null) {
				String scalar = stringifyScalar(item, "query." + key);
				validateQueryValue(scalar, "query." + key);
				encodedItems.add(encodeQueryComponent(scalar));
			}
		}
		if (!encodedItems.isEmpty()) {
			encodedPairs.add(encodeQueryComponent(key) + "=" + String.join(",", encodedItems));
		}
	}

	private static void validatePathSegment(String value, String fieldName) {
		if (value.isEmpty() || ".".equals(value)) {
			throw ApiLinkException.invalidArguments("Disallowed empty or dot path segment in " + fieldName);
		}
		if (containsAsciiControlChar(value)) {
			throw ApiLinkException.invalidArguments("Illegal control character in " + fieldName);
		}
		String lower = value.toLowerCase(Locale.ROOT);
		for (String forbidden : FORBIDDEN_PATH_TOKENS) {
			if (lower.contains(forbidden)) {
				throw ApiLinkException
					.invalidArguments("Disallowed path delimiter or traversal sequence in " + fieldName);
			}
		}
	}

	private static boolean containsAsciiControlChar(String value) {
		for (int i = 0; i < value.length(); i++) {
			char ch = value.charAt(i);
			if (ch <= 0x1F || ch == 0x7F) {
				return true;
			}
		}
		return false;
	}

	private static void validateQueryValue(String value, String fieldName) {
		if (value.indexOf('\r') >= 0 || value.indexOf('\n') >= 0 || value.indexOf('\0') >= 0) {
			throw ApiLinkException.invalidArguments("Illegal control character in " + fieldName);
		}
		if (value.toLowerCase(Locale.ROOT).contains("%00")) {
			throw ApiLinkException.invalidArguments("Disallowed encoded null byte in " + fieldName);
		}
	}

	private static String encodeQueryPair(String key, String value) {
		return encodeQueryComponent(key) + "=" + encodeQueryComponent(value);
	}

	private static String encodeQueryComponent(String input) {
		byte[] bytes = input.getBytes(StandardCharsets.UTF_8);
		StringBuilder sb = new StringBuilder(bytes.length);
		for (byte b : bytes) {
			int c = b & 0xFF;
			if (isRfc3986Unreserved(c)) {
				sb.append((char) c);
			}
			else {
				sb.append('%');
				sb.append(Character.toUpperCase(Character.forDigit((c >> 4) & 0xF, 16)));
				sb.append(Character.toUpperCase(Character.forDigit(c & 0xF, 16)));
			}
		}
		return sb.toString();
	}

	private static boolean isRfc3986Unreserved(int c) {
		boolean alpha = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
		boolean digit = c >= '0' && c <= '9';
		boolean mark = c == '-' || c == '.' || c == '_' || c == '~';
		return alpha || digit || mark;
	}

	static String stringifyScalar(Object value, String fieldName) {
		if (value instanceof Map<?, ?> || value instanceof List<?>) {
			throw ApiLinkException.invalidArguments("Expected scalar value for " + fieldName);
		}
		return String.valueOf(value);
	}

}
