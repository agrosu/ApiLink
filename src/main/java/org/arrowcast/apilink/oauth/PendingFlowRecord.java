package org.arrowcast.apilink.oauth;

import java.time.Instant;
import java.util.Objects;

/**
 * Immutable persistence record representing a row in {@code oauth_pending_flows}.
 */
public record PendingFlowRecord(
        String stateHash,
        String launchTicketHash,
        String ownerId,
        String serviceId,
        String keyId,
        byte[] pkceVerifierIv,
        byte[] pkceVerifierCt,
        String browserBindingHash,
        Instant launchConsumedAt,
        Instant expiresAt,
        Instant createdAt
) {

    public PendingFlowRecord {
        Objects.requireNonNull(stateHash, "stateHash must not be null");
        Objects.requireNonNull(launchTicketHash, "launchTicketHash must not be null");
        Objects.requireNonNull(ownerId, "ownerId must not be null");
        Objects.requireNonNull(serviceId, "serviceId must not be null");
        Objects.requireNonNull(keyId, "keyId must not be null");
        Objects.requireNonNull(browserBindingHash, "browserBindingHash must not be null");
        Objects.requireNonNull(expiresAt, "expiresAt must not be null");
        pkceVerifierIv = pkceVerifierIv == null ? null : pkceVerifierIv.clone();
        pkceVerifierCt = pkceVerifierCt == null ? null : pkceVerifierCt.clone();
    }

    @Override
    public byte[] pkceVerifierIv() {
        return pkceVerifierIv == null ? null : pkceVerifierIv.clone();
    }

    @Override
    public byte[] pkceVerifierCt() {
        return pkceVerifierCt == null ? null : pkceVerifierCt.clone();
    }

    public boolean hasPkceVerifier() {
        return pkceVerifierIv != null && pkceVerifierIv.length > 0
                && pkceVerifierCt != null && pkceVerifierCt.length > 0;
    }

    @Override
    public String toString() {
        return "PendingFlowRecord[ownerId=" + ownerId
                + ", serviceId=" + serviceId
                + ", keyId=" + keyId
                + ", hasPkceVerifier=" + hasPkceVerifier()
                + ", launchConsumedAt=" + launchConsumedAt
                + ", expiresAt=" + expiresAt + "]";
    }
}
