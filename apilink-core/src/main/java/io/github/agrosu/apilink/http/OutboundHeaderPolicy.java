package io.github.agrosu.apilink.http;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.util.Locale;
import java.util.OptionalLong;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Shared RFC 7230 outbound HTTP header validation policy and bounded retry/rate-limit
 * response header parsers.
 */
public final class OutboundHeaderPolicy {

	public static final long DEFAULT_RETRY_AFTER_SECONDS = 60L;

	public static final long MAX_RETRY_AFTER_SECONDS = 3_600L;

	private static final long MIN_EPOCH_SECONDS = 1_000_000_000L;

	private static final long MAX_EPOCH_SECONDS = 9_999_999_999L;

	public static final Pattern HEADER_NAME_PATTERN = Pattern.compile("^[!#$%&'*+\\-.^_`|~0-9a-zA-Z]+$");

	public static final Set<String> FORBIDDEN_HEADERS = Set.of("authorization", "host", "cookie", "forwarded",
			"transfer-encoding", "content-length", "connection", "te", "proxy-authorization", "proxy-connection",
			"keep-alive", "upgrade", "trailer", "accept-encoding");

	private OutboundHeaderPolicy() {
	}

	public static boolean isValidHeaderName(String name) {
		return name != null && !name.isBlank() && HEADER_NAME_PATTERN.matcher(name).matches();
	}

	public static boolean isForbiddenHeaderName(String name) {
		if (name == null) {
			return true;
		}
		String lower = name.toLowerCase(Locale.ROOT);
		return FORBIDDEN_HEADERS.contains(lower) || lower.startsWith("x-forwarded-");
	}

	public static boolean containsIllegalHeaderValueChar(String value) {
		if (value == null) {
			return true;
		}
		for (int i = 0; i < value.length(); i++) {
			char ch = value.charAt(i);
			if ((ch < 0x20 && ch != '\t') || ch == 0x7F) {
				return true;
			}
		}
		return false;
	}

	public static long parseRetryAfterSeconds(String headerValue, Clock clock) {
		return tryParseRetryAfterSeconds(headerValue, clock).orElse(DEFAULT_RETRY_AFTER_SECONDS);
	}

	public static OptionalLong tryParseRetryAfterSeconds(String headerValue, Clock clock) {
		if (headerValue == null || headerValue.isBlank()) {
			return OptionalLong.empty();
		}
		String trimmed = headerValue.trim();
		try {
			long seconds = Long.parseLong(trimmed);
			return OptionalLong.of(clampRetryAfter(seconds));
		}
		catch (NumberFormatException ignored) {
			// Try HTTP-date format
		}
		try {
			Instant target = ZonedDateTime.parse(trimmed, DateTimeFormatter.RFC_1123_DATE_TIME).toInstant();
			long seconds = Duration.between(clock.instant(), target).getSeconds();
			return OptionalLong.of(clampRetryAfter(seconds));
		}
		catch (RuntimeException ignored) {
			return OptionalLong.empty();
		}
	}

	public static OptionalLong tryParseEpochResetSeconds(String headerValue, Clock clock) {
		if (headerValue == null || headerValue.isBlank()) {
			return OptionalLong.empty();
		}
		String trimmed = headerValue.trim();
		long epochSeconds;
		try {
			epochSeconds = Long.parseLong(trimmed);
		}
		catch (NumberFormatException ex) {
			return OptionalLong.empty();
		}
		if (epochSeconds < MIN_EPOCH_SECONDS || epochSeconds > MAX_EPOCH_SECONDS) {
			return OptionalLong.empty();
		}
		long delta = epochSeconds - clock.instant().getEpochSecond();
		return OptionalLong.of(clampRetryAfter(delta));
	}

	public static long resolveRetryAfterSeconds(String retryAfterHeader, String rateLimitResetHeader, Clock clock) {
		OptionalLong fromRetryAfter = tryParseRetryAfterSeconds(retryAfterHeader, clock);
		if (fromRetryAfter.isPresent()) {
			return fromRetryAfter.getAsLong();
		}
		OptionalLong fromEpochReset = tryParseEpochResetSeconds(rateLimitResetHeader, clock);
		if (fromEpochReset.isPresent()) {
			return fromEpochReset.getAsLong();
		}
		return DEFAULT_RETRY_AFTER_SECONDS;
	}

	private static long clampRetryAfter(long seconds) {
		if (seconds < 1L) {
			return 1L;
		}
		return Math.min(seconds, MAX_RETRY_AFTER_SECONDS);
	}

}
