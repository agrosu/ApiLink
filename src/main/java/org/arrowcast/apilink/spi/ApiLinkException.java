package org.arrowcast.apilink.spi;

import java.util.Objects;

/**
 * Standardized domain exception mapped to structured MCP {@code isError: true} tool results.
 */
public final class ApiLinkException extends RuntimeException {

    public enum ErrorCode {
        RATE_LIMITED,
        INVALID_ARGUMENTS,
        REAUTH_REQUIRED,
        RESPONSE_TOO_LARGE,
        REDACTION_FAILED,
        UPSTREAM_ERROR
    }

    private final ErrorCode errorCode;
    private final boolean retryable;
    private final Long retryAfterSeconds;

    public ApiLinkException(ErrorCode errorCode, String message, boolean retryable, Long retryAfterSeconds) {
        this(errorCode, message, retryable, retryAfterSeconds, null);
    }

    public ApiLinkException(
            ErrorCode errorCode,
            String message,
            boolean retryable,
            Long retryAfterSeconds,
            Throwable cause
    ) {
        super(message, cause);
        this.errorCode = Objects.requireNonNull(errorCode, "errorCode must not be null");
        this.retryable = retryable;
        this.retryAfterSeconds = retryAfterSeconds;
    }

    public ErrorCode errorCode() {
        return errorCode;
    }

    public boolean retryable() {
        return retryable;
    }

    public Long retryAfterSeconds() {
        return retryAfterSeconds;
    }

    public static ApiLinkException rateLimited(String message, long retryAfterSeconds) {
        return new ApiLinkException(ErrorCode.RATE_LIMITED, message, true, Math.max(1L, retryAfterSeconds));
    }

    public static ApiLinkException invalidArguments(String message) {
        return new ApiLinkException(ErrorCode.INVALID_ARGUMENTS, message, false, null);
    }

    public static ApiLinkException reauthRequired(String message) {
        return new ApiLinkException(ErrorCode.REAUTH_REQUIRED, message, false, null);
    }

    public static ApiLinkException responseTooLarge(String message) {
        return new ApiLinkException(ErrorCode.RESPONSE_TOO_LARGE, message, false, null);
    }

    public static ApiLinkException redactionFailed(String message, Throwable cause) {
        return new ApiLinkException(ErrorCode.REDACTION_FAILED, message, false, null, cause);
    }

    public static ApiLinkException upstreamError(String message, boolean retryable) {
        return new ApiLinkException(ErrorCode.UPSTREAM_ERROR, message, retryable, null);
    }

    public static ApiLinkException upstreamError(String message, boolean retryable, Throwable cause) {
        return new ApiLinkException(ErrorCode.UPSTREAM_ERROR, message, retryable, null, cause);
    }
}
