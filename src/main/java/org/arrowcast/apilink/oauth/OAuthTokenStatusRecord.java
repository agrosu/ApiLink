package org.arrowcast.apilink.oauth;

import java.time.Instant;
import java.util.Objects;

/**
 * Immutable ciphertext-free metadata projection of a row in {@code oauth_tokens}
 * used by {@code GET /admin/oauth/status} and the background refresher.
 * Never carries access/refresh token ciphertexts or IVs.
 */
public record OAuthTokenStatusRecord(
        String ownerId,
        String serviceId,
        OAuthTokenRecord.Status status,
        String keyId,
        boolean hasRefreshToken,
        String tokenType,
        String scopes,
        Instant accessTokenExpiresAt,
        Instant refreshTokenExpiresAt,
        String lastErrorCode,
        long version,
        Instant updatedAt,
        Instant lastRefreshedAt,
        int consecutiveRefreshFailures,
        String refreshLeaseOwner,
        Instant refreshLeaseUntil
) {

    public OAuthTokenStatusRecord(
            String ownerId,
            String serviceId,
            OAuthTokenRecord.Status status,
            String keyId,
            boolean hasRefreshToken,
            String tokenType,
            String scopes,
            Instant accessTokenExpiresAt,
            Instant refreshTokenExpiresAt,
            String lastErrorCode,
            long version,
            Instant updatedAt
    ) {
        this(ownerId, serviceId, status, keyId, hasRefreshToken, tokenType, scopes,
                accessTokenExpiresAt, refreshTokenExpiresAt, lastErrorCode, version, updatedAt,
                updatedAt, 0, null, null);
    }

    public OAuthTokenStatusRecord {
        Objects.requireNonNull(ownerId, "ownerId must not be null");
        Objects.requireNonNull(serviceId, "serviceId must not be null");
        Objects.requireNonNull(status, "status must not be null");
        Objects.requireNonNull(keyId, "keyId must not be null");
        Objects.requireNonNull(accessTokenExpiresAt, "accessTokenExpiresAt must not be null");
        tokenType = (tokenType == null || tokenType.isBlank()) ? "Bearer" : tokenType;
    }
}
