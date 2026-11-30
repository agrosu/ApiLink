package org.arrowcast.apilink.spi;

import java.util.Objects;
import java.util.OptionalLong;

/**
 * Resolves outbound authentication headers for configured services, abstracting
 * static-header credentials and stateful OAuth 2.0 token coordination.
 */
public interface CredentialProvider {

    ResolvedCredential resolve(OwnerServiceKey key);

    ResolvedCredential forceRefreshIfVersionMatches(OwnerServiceKey key, long expectedVersion);

    record ResolvedCredential(String headerName, String headerValue, OptionalLong tokenVersion) {

        public ResolvedCredential {
            if (headerName == null || headerName.isBlank()) {
                throw new IllegalArgumentException("headerName must not be blank");
            }
            Objects.requireNonNull(headerValue, "headerValue must not be null");
            tokenVersion = tokenVersion == null ? OptionalLong.empty() : tokenVersion;
        }

        @Override
        public String toString() {
            return "ResolvedCredential[headerName=" + headerName
                    + ", headerValue=[REDACTED], tokenVersion=" + tokenVersion + "]";
        }
    }
}
