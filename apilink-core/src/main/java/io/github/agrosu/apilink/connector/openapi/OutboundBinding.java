package io.github.agrosu.apilink.connector.openapi;

import java.net.URI;
import java.time.Duration;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Objects;
import java.util.Set;

import org.jspecify.annotations.Nullable;

public record OutboundBinding(URI validatedOrigin, Set<String> allowedHosts, Duration connectTimeout,
		Duration readTimeout, Duration totalTimeout, @Nullable String idempotencyHeaderName,
		@Nullable String serverIdempotencyKey) {

	public OutboundBinding {
		Objects.requireNonNull(validatedOrigin, "validatedOrigin must not be null");
		validateTimeout(connectTimeout, "connectTimeout");
		validateTimeout(readTimeout, "readTimeout");
		validateTimeout(totalTimeout, "totalTimeout");
		if (!"https".equalsIgnoreCase(validatedOrigin.getScheme())
				&& !"http".equalsIgnoreCase(validatedOrigin.getScheme())) {
			throw new IllegalArgumentException("validatedOrigin must use HTTP or HTTPS");
		}
		if (validatedOrigin.getRawQuery() != null || validatedOrigin.getRawFragment() != null) {
			throw new IllegalArgumentException("validatedOrigin must not contain query or fragment");
		}
		allowedHosts = Collections.unmodifiableSet(new LinkedHashSet<>(allowedHosts == null ? Set.of() : allowedHosts));
		if (allowedHosts.isEmpty()) {
			throw new IllegalArgumentException("allowedHosts must not be empty");
		}
		String host = validatedOrigin.getHost();
		if (host == null || !allowedHosts.contains(host)) {
			throw new IllegalArgumentException("validatedOrigin host is not allowed");
		}
	}

	private static void validateTimeout(Duration timeout, String name) {
		Objects.requireNonNull(timeout, name + " must not be null");
		if (timeout.isZero() || timeout.isNegative() || timeout.compareTo(Duration.ofMillis(Integer.MAX_VALUE)) > 0) {
			throw new IllegalArgumentException(name + " must be positive and at most " + Integer.MAX_VALUE + " ms");
		}
	}
}
