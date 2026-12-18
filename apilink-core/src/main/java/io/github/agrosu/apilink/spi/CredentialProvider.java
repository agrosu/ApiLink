package io.github.agrosu.apilink.spi;

import java.util.Objects;
import java.util.OptionalLong;

/**
 * Resolves outbound authentication headers for configured services, abstracting
 * static-header credentials and stateful OAuth 2.0 token coordination.
 *
 * <p>
 * Implementations should throw {@link IllegalArgumentException} for unknown/unconfigured
 * services, {@link IllegalStateException} for unsupported auth strategies, and
 * {@link ApiLinkException} for runtime credential, re-authorization, rate-limit, or
 * upstream token errors.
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
			return "ResolvedCredential[headerName=" + headerName + ", headerValue=[REDACTED], tokenVersion="
					+ tokenVersion + "]";
		}
	}

}
