package org.arrowcast.apilink.gateway;

import java.time.Duration;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import io.github.bucket4j.Bandwidth;
import io.github.bucket4j.Bucket;
import io.github.bucket4j.ConsumptionProbe;
import io.github.bucket4j.TimeMeter;
import org.arrowcast.apilink.config.ApiLinkProperties;
import org.arrowcast.apilink.spi.ActionType;
import org.arrowcast.apilink.spi.OwnerServiceKey;
import org.arrowcast.apilink.spi.RateLimiter;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

/**
 * In-memory Bucket4j {@link RateLimiter} enforcing per-service read quotas and atomic
 * multi-bandwidth write budgets (minute + hourly in a single bucket so hourly denials
 * never drain minute tokens), backed by bounded Caffeine caches.
 */
@Component
public class Bucket4jRateLimiter implements RateLimiter {

    public static final long MAX_BUCKETS = 10_000L;
    public static final Duration BUCKET_EXPIRE_AFTER_ACCESS = Duration.ofHours(2);

    private static final long NANOS_PER_SECOND = 1_000_000_000L;

    private final ApiLinkProperties.RateLimitProperties defaultConfig;
    private final Map<String, ApiLinkProperties.RateLimitProperties> serviceConfigs;
    private final TimeMeter timeMeter;
    private final Cache<OwnerServiceKey, Bucket> readBuckets;
    private final Cache<OwnerServiceKey, Bucket> writeBuckets;

    @Autowired
    public Bucket4jRateLimiter(ApiLinkProperties properties) {
        this(properties, TimeMeter.SYSTEM_MILLISECONDS, MAX_BUCKETS);
    }

    Bucket4jRateLimiter(ApiLinkProperties properties, TimeMeter timeMeter) {
        this(properties, timeMeter, MAX_BUCKETS);
    }

    Bucket4jRateLimiter(ApiLinkProperties properties, TimeMeter timeMeter, long maxBuckets) {
        this(
                Objects.requireNonNull(properties, "properties must not be null").defaults().rateLimit(),
                buildServiceConfigs(properties),
                timeMeter,
                maxBuckets
        );
    }

    public Bucket4jRateLimiter(ApiLinkProperties.RateLimitProperties config, TimeMeter timeMeter) {
        this(config, Map.of(), timeMeter, MAX_BUCKETS);
    }

    Bucket4jRateLimiter(ApiLinkProperties.RateLimitProperties config, TimeMeter timeMeter, long maxBuckets) {
        this(config, Map.of(), timeMeter, maxBuckets);
    }

    private Bucket4jRateLimiter(
            ApiLinkProperties.RateLimitProperties defaultConfig,
            Map<String, ApiLinkProperties.RateLimitProperties> serviceConfigs,
            TimeMeter timeMeter,
            long maxBuckets
    ) {
        this.defaultConfig = Objects.requireNonNull(defaultConfig, "config must not be null");
        this.serviceConfigs = Collections.unmodifiableMap(new LinkedHashMap<>(serviceConfigs));
        this.timeMeter = Objects.requireNonNull(timeMeter, "timeMeter must not be null");
        if (maxBuckets <= 0) {
            throw new IllegalArgumentException("maxBuckets must be > 0");
        }
        this.readBuckets = Caffeine.newBuilder()
                .ticker(timeMeter::currentTimeNanos)
                .maximumSize(maxBuckets)
                .expireAfterAccess(BUCKET_EXPIRE_AFTER_ACCESS)
                .build();
        this.writeBuckets = Caffeine.newBuilder()
                .ticker(timeMeter::currentTimeNanos)
                .maximumSize(maxBuckets)
                .expireAfterAccess(BUCKET_EXPIRE_AFTER_ACCESS)
                .build();
    }

    private static Map<String, ApiLinkProperties.RateLimitProperties> buildServiceConfigs(ApiLinkProperties properties) {
        Map<String, ApiLinkProperties.RateLimitProperties> map = new LinkedHashMap<>();
        for (Map.Entry<String, ApiLinkProperties.ServiceConfig> entry : properties.services().entrySet()) {
            if (entry.getValue() != null) {
                map.put(entry.getKey(), entry.getValue().effectiveRateLimit(properties.defaults()));
            }
        }
        return map;
    }

    @Override
    public RateLimitDecision tryConsume(OwnerServiceKey key, ActionType actionType) {
        Objects.requireNonNull(key, "key must not be null");
        Objects.requireNonNull(actionType, "actionType must not be null");

        Bucket bucket = switch (actionType) {
            case READ -> readBuckets.get(key, k -> createReadBucket(k.serviceId()));
            case WRITE -> writeBuckets.get(key, k -> createWriteBucket(k.serviceId()));
            case DESTRUCTIVE, UNKNOWN -> null;
        };

        if (bucket == null) {
            return RateLimitDecision.deny(60L);
        }

        ConsumptionProbe probe = bucket.tryConsumeAndReturnRemaining(1L);
        if (probe.isConsumed()) {
            return RateLimitDecision.allow();
        }
        long waitSeconds = Math.max(1L, (probe.getNanosToWaitForRefill() + NANOS_PER_SECOND - 1L) / NANOS_PER_SECOND);
        return RateLimitDecision.deny(waitSeconds);
    }

    long estimatedReadBucketCount() {
        readBuckets.cleanUp();
        return readBuckets.estimatedSize();
    }

    long estimatedWriteBucketCount() {
        writeBuckets.cleanUp();
        return writeBuckets.estimatedSize();
    }

    private Bucket createReadBucket(String serviceId) {
        ApiLinkProperties.RateLimitProperties effective = serviceConfigs.getOrDefault(serviceId, defaultConfig);
        long perMin = effective.perInstanceReadPerMinute();
        return Bucket.builder()
                .withCustomTimePrecision(timeMeter)
                .addLimit(Bandwidth.builder()
                        .capacity(perMin)
                        .refillGreedy(perMin, Duration.ofMinutes(1))
                        .build())
                .build();
    }

    private Bucket createWriteBucket(String serviceId) {
        ApiLinkProperties.RateLimitProperties effective = serviceConfigs.getOrDefault(serviceId, defaultConfig);
        long perMin = effective.perInstanceWritePerMinute();
        long perHour = effective.perInstanceWritePerHour();
        return Bucket.builder()
                .withCustomTimePrecision(timeMeter)
                .addLimit(Bandwidth.builder()
                        .capacity(perMin)
                        .refillGreedy(perMin, Duration.ofMinutes(1))
                        .build())
                .addLimit(Bandwidth.builder()
                        .capacity(perHour)
                        .refillGreedy(perHour, Duration.ofHours(1))
                        .build())
                .build();
    }
}
