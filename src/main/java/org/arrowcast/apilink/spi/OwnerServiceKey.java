package org.arrowcast.apilink.spi;

import java.util.Objects;

/**
 * Composite ownership boundary key separating credentials and rate-limit buckets
 * by owner and configured service ID.
 */
public record OwnerServiceKey(String ownerId, String serviceId) {

    public static final String DEFAULT_OWNER_ID = "default";

    public OwnerServiceKey {
        if (ownerId == null || ownerId.isBlank()) {
            throw new IllegalArgumentException("ownerId must not be blank");
        }
        if (serviceId == null || serviceId.isBlank()) {
            throw new IllegalArgumentException("serviceId must not be blank");
        }
    }

    public static OwnerServiceKey forDefaultOwner(String serviceId) {
        return new OwnerServiceKey(DEFAULT_OWNER_ID, Objects.requireNonNull(serviceId, "serviceId must not be null"));
    }
}
