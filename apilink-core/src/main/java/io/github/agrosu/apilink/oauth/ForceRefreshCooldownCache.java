package io.github.agrosu.apilink.oauth;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Objects;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import com.github.benmanes.caffeine.cache.Ticker;

final class ForceRefreshCooldownCache<K> {

	private final Duration cooldown;

	private final Cache<K, ForceRefreshEpoch> epochs;

	ForceRefreshCooldownCache(long maxEntries, Duration cooldown, Ticker ticker) {
		this.cooldown = Objects.requireNonNull(cooldown, "cooldown must not be null");
		Caffeine<Object, Object> builder = Caffeine.newBuilder()
			.maximumSize(maxEntries)
			.expireAfterWrite(cooldown.multipliedBy(2));
		if (ticker != null) {
			builder.ticker(ticker);
		}
		this.epochs = builder.build();
	}

	static <K> ForceRefreshCooldownCache<K> withClockTicker(long maxEntries, Duration cooldown, Clock clock) {
		Instant baseInstant = clock.instant();
		Ticker ticker = () -> Duration.between(baseInstant, clock.instant()).toNanos();
		return new ForceRefreshCooldownCache<>(maxEntries, cooldown, ticker);
	}

	boolean isInCooldown(K key, long expectedVersion, Instant now) {
		ForceRefreshEpoch lastEpoch = epochs.getIfPresent(key);
		if (lastEpoch == null || lastEpoch.version() != expectedVersion) {
			return false;
		}
		return Duration.between(lastEpoch.timestamp(), now).compareTo(cooldown) < 0;
	}

	void record(K key, long version, Instant now) {
		epochs.put(key, new ForceRefreshEpoch(version, now));
	}

	void invalidate(K key) {
		epochs.invalidate(key);
	}

	long estimatedSize() {
		epochs.cleanUp();
		return epochs.estimatedSize();
	}

	private record ForceRefreshEpoch(long version, Instant timestamp) {
	}

}
