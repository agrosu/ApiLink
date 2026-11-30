package org.arrowcast.apilink.http;

/**
 * Thrown by {@link BoundedStreamReader} when an upstream response exceeds
 * the configured hard byte ceiling ({@code max-response-read-bytes}).
 */
public final class ResponseTooLargeException extends RuntimeException {

    private final int maxBytes;

    public ResponseTooLargeException(String message, int maxBytes) {
        super(message);
        this.maxBytes = maxBytes;
    }

    public int maxBytes() {
        return maxBytes;
    }
}
