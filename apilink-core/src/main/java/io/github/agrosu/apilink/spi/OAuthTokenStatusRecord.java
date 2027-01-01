package io.github.agrosu.apilink.spi;

import java.time.Instant;
import java.util.Objects;

public record OAuthTokenStatusRecord(String ownerId, String serviceId, OAuthTokenRecord.Status status, String keyId,
		boolean hasRefreshToken, String tokenType, String scopes, Instant accessTokenExpiresAt,
		Instant refreshTokenExpiresAt, String lastErrorCode, long version, Instant updatedAt, Instant lastRefreshedAt,
		int consecutiveRefreshFailures, String refreshLeaseOwner, Instant refreshLeaseUntil) {

	public OAuthTokenStatusRecord(String ownerId, String serviceId, OAuthTokenRecord.Status status, String keyId,
			boolean hasRefreshToken, String tokenType, String scopes, Instant accessTokenExpiresAt,
			Instant refreshTokenExpiresAt, String lastErrorCode, long version, Instant updatedAt) {
		this(ownerId, serviceId, status, keyId, hasRefreshToken, tokenType, scopes, accessTokenExpiresAt,
				refreshTokenExpiresAt, lastErrorCode, version, updatedAt, updatedAt, 0, null, null);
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
