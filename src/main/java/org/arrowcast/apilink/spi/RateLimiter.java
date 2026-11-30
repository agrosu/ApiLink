package org.arrowcast.apilink.spi;

/**
 * Per-service rate limiter SPI enforcing read quotas and atomic multi-bandwidth write budgets.
 */
public interface RateLimiter {

    RateLimitDecision tryConsume(OwnerServiceKey key, ActionType actionType);

    record RateLimitDecision(boolean allowed, long retryAfterSeconds) {

        public RateLimitDecision {
            if (retryAfterSeconds < 0) {
                throw new IllegalArgumentException("retryAfterSeconds must be >= 0");
            }
        }

        public static RateLimitDecision allow() {
            return new RateLimitDecision(true, 0L);
        }

        public static RateLimitDecision deny(long retryAfterSeconds) {
            return new RateLimitDecision(false, Math.max(1L, retryAfterSeconds));
        }
    }
}
