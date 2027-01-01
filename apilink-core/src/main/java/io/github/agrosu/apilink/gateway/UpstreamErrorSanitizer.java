package io.github.agrosu.apilink.gateway;

import java.nio.charset.StandardCharsets;
import java.util.Objects;
import java.util.regex.Pattern;

import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

final class UpstreamErrorSanitizer {

	static final int MAX_ERROR_SUMMARY_CHARS = 256;

	private static final int MAX_ERROR_BODY_SAMPLE_BYTES = 16_384;

	private static final int MAX_ERROR_JSON_PARSE_BYTES = 65_536;

	private static final Pattern HTML_TAG_PATTERN = Pattern.compile("<[^>]+>");

	private static final Pattern CONTROL_OR_WHITESPACE = Pattern.compile("[\\p{Cntrl}\\s]+");

	private final PiiRedactor piiRedactor;

	private final ObjectMapper objectMapper;

	UpstreamErrorSanitizer(PiiRedactor piiRedactor, ObjectMapper objectMapper) {
		this.piiRedactor = Objects.requireNonNull(piiRedactor, "piiRedactor must not be null");
		this.objectMapper = Objects.requireNonNull(objectMapper, "objectMapper must not be null");
	}

	String buildSanitizedSummary(String serviceId, int status, byte[] rawBody) {
		String prefix = "Upstream returned HTTP " + status;
		if (rawBody == null || rawBody.length == 0) {
			return prefix;
		}
		if (looksLikeJson(rawBody)) {
			String jsonSummary = trySanitizeJsonError(serviceId, prefix, rawBody);
			if (jsonSummary != null) {
				return jsonSummary;
			}
		}
		return sanitizePlainOrHtmlError(serviceId, prefix, rawBody);
	}

	private String trySanitizeJsonError(String serviceId, String prefix, byte[] rawBody) {
		if (rawBody.length > MAX_ERROR_JSON_PARSE_BYTES) {
			return prefix;
		}
		JsonNode parsedError = tryParseJson(rawBody);
		if (parsedError == null || parsedError.isMissingNode()) {
			return null;
		}
		PiiRedactor.RedactionResult redactedJson = piiRedactor.redact(serviceId, parsedError);
		String compact = objectMapper.writeValueAsString(redactedJson.node());
		String cleaned = CONTROL_OR_WHITESPACE.matcher(compact).replaceAll(" ").trim();
		if (cleaned.isEmpty()) {
			return prefix;
		}
		return truncateUtf16Safe(prefix + ": " + cleaned, MAX_ERROR_SUMMARY_CHARS);
	}

	private JsonNode tryParseJson(byte[] rawBody) {
		try {
			return objectMapper.readTree(rawBody);
		}
		catch (RuntimeException ignored) {
			return null;
		}
	}

	private String sanitizePlainOrHtmlError(String serviceId, String prefix, byte[] rawBody) {
		int sampleLen = utf8SafePrefixLength(rawBody, Math.min(rawBody.length, MAX_ERROR_BODY_SAMPLE_BYTES));
		boolean clipped = sampleLen < rawBody.length;
		String raw = new String(rawBody, 0, sampleLen, StandardCharsets.UTF_8);
		if (clipped) {
			raw = dropTrailingIncompleteFragment(raw);
			if (raw.isEmpty()) {
				return prefix;
			}
		}
		String stripped = HTML_TAG_PATTERN.matcher(raw).replaceAll(" ");
		stripped = CONTROL_OR_WHITESPACE.matcher(stripped).replaceAll(" ").trim();
		if (stripped.isEmpty()) {
			return prefix;
		}
		String redacted = piiRedactor.redactText(serviceId, stripped);
		return truncateUtf16Safe(prefix + ": " + redacted, MAX_ERROR_SUMMARY_CHARS);
	}

	private static boolean looksLikeJson(byte[] rawBody) {
		for (byte b : rawBody) {
			if (b == ' ' || b == '\t' || b == '\r' || b == '\n') {
				continue;
			}
			return b == '{' || b == '[';
		}
		return false;
	}

	private static int utf8SafePrefixLength(byte[] bytes, int maxLen) {
		if (maxLen <= 0 || maxLen >= bytes.length) {
			return Math.max(0, maxLen);
		}
		if ((bytes[maxLen] & 0xC0) != 0x80) {
			return maxLen;
		}
		int len = maxLen;
		int stepped = 0;
		while (len > 0 && stepped < 3 && (bytes[len - 1] & 0xC0) == 0x80) {
			len--;
			stepped++;
		}
		if (len > 0 && (bytes[len - 1] & 0xC0) == 0xC0) {
			len--;
		}
		return len;
	}

	private static String dropTrailingIncompleteFragment(String sampled) {
		int lastOpenTag = sampled.lastIndexOf('<');
		int lastCloseTag = sampled.lastIndexOf('>');
		if (lastOpenTag > lastCloseTag) {
			return sampled.substring(0, lastOpenTag);
		}
		int cut = sampled.length() - 1;
		while (cut >= 0 && !Character.isWhitespace(sampled.charAt(cut)) && sampled.charAt(cut) != '>') {
			cut--;
		}
		if (cut < 0) {
			return "";
		}
		return sampled.charAt(cut) == '>' ? sampled.substring(0, cut + 1) : sampled.substring(0, cut);
	}

	private static String truncateUtf16Safe(String value, int maxChars) {
		if (value.length() <= maxChars) {
			return value;
		}
		int end = Math.max(0, maxChars - 3);
		if (end > 0 && Character.isHighSurrogate(value.charAt(end - 1))) {
			end--;
		}
		return value.substring(0, end) + "...";
	}

}
