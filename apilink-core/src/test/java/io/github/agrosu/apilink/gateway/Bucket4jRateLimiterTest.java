package io.github.agrosu.apilink.gateway;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.List;
import java.util.Map;

import io.github.agrosu.apilink.config.ApiLinkProperties;
import io.github.agrosu.apilink.spi.ActionType;
import io.github.agrosu.apilink.spi.OwnerServiceKey;
import io.github.agrosu.apilink.spi.RateLimiter;
import io.github.bucket4j.TimeMeter;
import org.junit.jupiter.api.Test;

class Bucket4jRateLimiterTest {

	@Test
	void rejectsNonPositiveMaxBuckets() {
		ApiLinkProperties.RateLimitProperties cfg = new ApiLinkProperties.RateLimitProperties(10, 5, 20);
		assertThatThrownBy(() -> new Bucket4jRateLimiter(cfg, TimeMeter.SYSTEM_MILLISECONDS, 0L))
			.isInstanceOf(IllegalArgumentException.class);
	}

	@Test
	void deniesDestructiveAndUnknownActionTypesFailClosed() {
		Bucket4jRateLimiter limiter = new Bucket4jRateLimiter(new ApiLinkProperties.RateLimitProperties(10, 5, 20),
				TimeMeter.SYSTEM_MILLISECONDS);
		OwnerServiceKey key = OwnerServiceKey.forDefaultOwner("shop");

		assertThat(limiter.tryConsume(key, ActionType.DESTRUCTIVE)).isEqualTo(RateLimiter.RateLimitDecision.deny(60L));
		assertThat(limiter.tryConsume(key, ActionType.UNKNOWN)).isEqualTo(RateLimiter.RateLimitDecision.deny(60L));
		assertThat(limiter.estimatedReadBucketCount()).isZero();
		assertThat(limiter.estimatedWriteBucketCount()).isZero();
	}

	@Test
	void enforcesReadQuotaAndTracksBucketCountsWithPerServiceOverrides() {
		ApiLinkProperties.ServiceConfig customService = new ApiLinkProperties.ServiceConfig(
				"classpath:specs/local-mock-commerce-oas30.yaml", "a".repeat(64), "https://api.shop.example.com",
				List.of("api.shop.example.com"), null, null,
				new ApiLinkProperties.AuthConfig("static-header", null, null, null, null, null, List.of(), null, null,
						null, Map.of(), Map.of(), "X-Key", "", "secret"),
				new ApiLinkProperties.ExposeConfig(List.of("listOrders"), List.of(), List.of()), Map.of(), null,
				new ApiLinkProperties.ServiceRateLimitOverride(2, 1, 2), null);
		ApiLinkProperties props = new ApiLinkProperties(1,
				new ApiLinkProperties.SecurityProperties(List.of("m".repeat(32)), List.of("a".repeat(32)), 65536,
						List.of()),
				new ApiLinkProperties.OAuthProperties(false, "", 300, 30, "v1", Map.of()),
				ApiLinkProperties.DefaultsProperties.standard(), Map.of("shop", customService));

		Bucket4jRateLimiter limiter = new Bucket4jRateLimiter(props);
		OwnerServiceKey key = OwnerServiceKey.forDefaultOwner("shop");

		assertThat(limiter.tryConsume(key, ActionType.READ).allowed()).isTrue();
		assertThat(limiter.tryConsume(key, ActionType.READ).allowed()).isTrue();
		RateLimiter.RateLimitDecision deniedRead = limiter.tryConsume(key, ActionType.READ);
		assertThat(deniedRead.allowed()).isFalse();
		assertThat(deniedRead.retryAfterSeconds()).isGreaterThanOrEqualTo(1L);
		assertThat(limiter.estimatedReadBucketCount()).isEqualTo(1L);

		assertThat(limiter.tryConsume(key, ActionType.WRITE).allowed()).isTrue();
		assertThat(limiter.tryConsume(key, ActionType.WRITE).allowed()).isFalse();
		assertThat(limiter.estimatedWriteBucketCount()).isEqualTo(1L);
	}

}
