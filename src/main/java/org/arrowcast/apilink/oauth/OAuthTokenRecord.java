package org.arrowcast.apilink.oauth;

import java.time.Instant;
import java.util.Objects;

/**
 * Immutable persistence record representing a row in {@code oauth_tokens}.
 */
public record OAuthTokenRecord(
        String ownerId,
        String serviceId,
        Status status,
        String keyId,
        byte[] accessTokenIv,
        byte[] accessTokenCt,
        byte[] refreshTokenIv,
        byte[] refreshTokenCt,
        String tokenType,
        String scopes,
        Instant accessTokenExpiresAt,
        Instant refreshTokenExpiresAt,
        String lastErrorCode,
        long version,
        Instant updatedAt
) {

    public enum Status {
        ACTIVE,
        REAUTH_REQUIRED
    }

    public OAuthTokenRecord {
        Objects.requireNonNull(ownerId, "ownerId must not be null");
        Objects.requireNonNull(serviceId, "serviceId must not be null");
        Objects.requireNonNull(status, "status must not be null");
        Objects.requireNonNull(keyId, "keyId must not be null");
        Objects.requireNonNull(accessTokenIv, "accessTokenIv must not be null");
        Objects.requireNonNull(accessTokenCt, "accessTokenCt must not be null");
        Objects.requireNonNull(accessTokenExpiresAt, "accessTokenExpiresAt must not be null");
        accessTokenIv = accessTokenIv.clone();
        accessTokenCt = accessTokenCt.clone();
        refreshTokenIv = refreshTokenIv == null ? null : refreshTokenIv.clone();
        refreshTokenCt = refreshTokenCt == null ? null : refreshTokenCt.clone();
        tokenType = (tokenType == null || tokenType.isBlank()) ? "Bearer" : tokenType;
    }

    @Override
    public byte[] accessTokenIv() {
        return accessTokenIv.clone();
    }

    @Override
    public byte[] accessTokenCt() {
        return accessTokenCt.clone();
    }

    @Override
    public byte[] refreshTokenIv() {
        return refreshTokenIv == null ? null : refreshTokenIv.clone();
    }

    @Override
    public byte[] refreshTokenCt() {
        return refreshTokenCt == null ? null : refreshTokenCt.clone();
    }

    public boolean hasRefreshToken() {
        return refreshTokenIv != null && refreshTokenIv.length > 0
                && refreshTokenCt != null && refreshTokenCt.length > 0;
    }

    @Override
    public String toString() {
        return "OAuthTokenRecord[ownerId=" + ownerId
                + ", serviceId=" + serviceId
                + ", status=" + status
                + ", keyId=" + keyId
                + ", hasRefreshToken=" + hasRefreshToken()
                + ", tokenType=" + tokenType
                + ", accessTokenExpiresAt=" + accessTokenExpiresAt
                + ", refreshTokenExpiresAt=" + refreshTokenExpiresAt
                + ", version=" + version + "]";
    }
}
