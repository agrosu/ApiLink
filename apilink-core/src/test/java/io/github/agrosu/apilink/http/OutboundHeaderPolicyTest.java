package io.github.agrosu.apilink.http;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;

import org.junit.jupiter.api.Test;

class OutboundHeaderPolicyTest {

	private static final Instant NOW = Instant.parse("2026-12-18T12:00:00Z");

	private static final Clock FIXED_CLOCK = Clock.fixed(NOW, ZoneOffset.UTC);

	@Test
	void validatesHeaderNames() {
		assertThat(OutboundHeaderPolicy.isValidHeaderName("X-Custom-Header")).isTrue();
		assertThat(OutboundHeaderPolicy.isValidHeaderName(null)).isFalse();
		assertThat(OutboundHeaderPolicy.isValidHeaderName("   ")).isFalse();
		assertThat(OutboundHeaderPolicy.isValidHeaderName("Bad Header")).isFalse();
	}

	@Test
	void identifiesForbiddenAndForwardedHeaders() {
		assertThat(OutboundHeaderPolicy.isForbiddenHeaderName(null)).isTrue();
		assertThat(OutboundHeaderPolicy.isForbiddenHeaderName("Authorization")).isTrue();
		assertThat(OutboundHeaderPolicy.isForbiddenHeaderName("X-Forwarded-For")).isTrue();
		assertThat(OutboundHeaderPolicy.isForbiddenHeaderName("Accept-Encoding")).isTrue();
		assertThat(OutboundHeaderPolicy.isForbiddenHeaderName("X-Custom-Tenant")).isFalse();
	}

	@Test
	void rejectsControlCharsInHeaderValuesWhileAllowingTabs() {
		assertThat(OutboundHeaderPolicy.containsIllegalHeaderValueChar(null)).isTrue();
		assertThat(OutboundHeaderPolicy.containsIllegalHeaderValueChar("ok\tvalue")).isFalse();
		assertThat(OutboundHeaderPolicy.containsIllegalHeaderValueChar("bad\rvalue")).isTrue();
		assertThat(OutboundHeaderPolicy.containsIllegalHeaderValueChar("bad\nvalue")).isTrue();
		assertThat(OutboundHeaderPolicy.containsIllegalHeaderValueChar("bad\u007Fvalue")).isTrue();
	}

	@Test
	void parsesAndClampsRetryAfterDeltaAndHttpDateHeaders() {
		assertThat(OutboundHeaderPolicy.tryParseRetryAfterSeconds(null, FIXED_CLOCK)).isEmpty();
		assertThat(OutboundHeaderPolicy.tryParseRetryAfterSeconds("  ", FIXED_CLOCK)).isEmpty();
		assertThat(OutboundHeaderPolicy.tryParseRetryAfterSeconds("0", FIXED_CLOCK)).hasValue(1L);
		assertThat(OutboundHeaderPolicy.tryParseRetryAfterSeconds("99999", FIXED_CLOCK))
			.hasValue(OutboundHeaderPolicy.MAX_RETRY_AFTER_SECONDS);

		String futureDate = DateTimeFormatter.RFC_1123_DATE_TIME
			.format(ZonedDateTime.ofInstant(NOW.plusSeconds(45), ZoneOffset.UTC));
		assertThat(OutboundHeaderPolicy.parseRetryAfterSeconds(futureDate, FIXED_CLOCK)).isEqualTo(45L);
		assertThat(OutboundHeaderPolicy.parseRetryAfterSeconds("not-a-date", FIXED_CLOCK))
			.isEqualTo(OutboundHeaderPolicy.DEFAULT_RETRY_AFTER_SECONDS);
	}

	@Test
	void parsesEpochResetAndResolvesPrecedence() {
		assertThat(OutboundHeaderPolicy.tryParseEpochResetSeconds(null, FIXED_CLOCK)).isEmpty();
		assertThat(OutboundHeaderPolicy.tryParseEpochResetSeconds("abc", FIXED_CLOCK)).isEmpty();
		assertThat(OutboundHeaderPolicy.tryParseEpochResetSeconds("999", FIXED_CLOCK)).isEmpty();
		assertThat(OutboundHeaderPolicy.tryParseEpochResetSeconds("10000000000", FIXED_CLOCK)).isEmpty();

		long futureEpoch = NOW.plusSeconds(120).getEpochSecond();
		assertThat(OutboundHeaderPolicy.tryParseEpochResetSeconds(String.valueOf(futureEpoch), FIXED_CLOCK))
			.hasValue(120L);
		assertThat(OutboundHeaderPolicy.resolveRetryAfterSeconds("30", String.valueOf(futureEpoch), FIXED_CLOCK))
			.isEqualTo(30L);
		assertThat(OutboundHeaderPolicy.resolveRetryAfterSeconds(null, String.valueOf(futureEpoch), FIXED_CLOCK))
			.isEqualTo(120L);
		assertThat(OutboundHeaderPolicy.resolveRetryAfterSeconds(null, null, FIXED_CLOCK))
			.isEqualTo(OutboundHeaderPolicy.DEFAULT_RETRY_AFTER_SECONDS);
	}

}
