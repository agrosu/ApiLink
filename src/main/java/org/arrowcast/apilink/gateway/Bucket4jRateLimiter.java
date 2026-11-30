package org.arrowcast.apilink.gateway;

import java.time.Duration;
import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;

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
 * never drain minute tokens).
 */
@Component
public class Bucket4jRateLimiter implements RateLimiter {

    private static final long NANOS_PER_SECOND = 1_000_000_000L;

    private final ApiLinkProperties.RateLimitProperties config;
    private final TimeMeter timeMeter;
    private final ConcurrentHashMap<OwnerServiceKey, Bucket> readBuckets = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<OwnerServiceKey, Bucket> writeBuckets = new ConcurrentHashMap<>();

    @Autowired
    public Bucket4jRateLimiter(ApiLinkProperties properties) {
        this(Objects.requireNonNull(properties, "properties must not be null").defaults().rateLimit(),
                TimeMeter.SYSTEM_MILLISECONDS);
    }

    public Bucket4jRateLimiter(ApiLinkProperties.RateLimitProperties config, TimeMeter timeMeter) {
        this.config = Objects.requireNonNull(config, "config must not be null");
        this.timeMeter = Objects.requireNonNull(timeMeter, "timeMeter must not be null");
    }

    @Override
    public RateLimitDecision tryConsume(OwnerServiceKey key, ActionType actionType) {
        Objects.requireNonNull(key, "key must not be null");
        Objects.requireNonNull(actionType, "actionType must not be null");

        Bucket bucket = switch (actionType) {
            case READ -> readBuckets.computeIfAbsent(key, ignored -> createReadBucket());
            case WRITE -> writeBuckets.computeIfAbsent(key, ignored -> createWriteBucket());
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

    private Bucket createReadBucket() {
        long perMin = config.perInstanceReadPerMinute();
        return Bucket.builder()
                .withCustomTimePrecision(timeMeter)
                .addLimit(Bandwidth.builder()
                        .capacity(perMin)
                        .refillGreedy(perMin, Duration.ofMinutes(1))
                        .build())
                .build();
    }

    private Bucket createWriteBucket() {
        long perMin = config.perInstanceWritePerMinute();
        long perHour = config.perInstanceWritePerHour();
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
