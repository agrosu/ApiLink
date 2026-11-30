package org.arrowcast.apilink.http;

/**
 * Thrown when an outbound HTTP request or DNS resolution violates ApiLink's
 * SSRF IP blocklist, scheme rules, or per-service {@code allowed-hosts} allowlist.
 */
public final class SsrfBlockedException extends RuntimeException {

    public SsrfBlockedException(String message) {
        super(message);
    }

    public SsrfBlockedException(String message, Throwable cause) {
        super(message, cause);
    }
}
