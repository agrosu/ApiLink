package org.arrowcast.apilink.gateway;

import java.util.Objects;

import org.arrowcast.apilink.spi.ApiLinkException;

/**
 * Outcome of executing a tool call through {@link ToolInvocationPipeline}.
 */
public sealed interface InvocationResult permits InvocationResult.Completed, InvocationResult.Denied {

    record Completed(
            String jsonBody,
            boolean truncated,
            int redactionCount
    ) implements InvocationResult {

        public Completed {
            Objects.requireNonNull(jsonBody, "jsonBody must not be null");
            if (redactionCount < 0) {
                throw new IllegalArgumentException("redactionCount must be >= 0");
            }
        }
    }

    record Denied(
            ApiLinkException.ErrorCode code,
            String message,
            boolean retryable,
            Long retryAfterSeconds
    ) implements InvocationResult {

        public Denied {
            Objects.requireNonNull(code, "code must not be null");
            message = message == null ? code.name() : message;
        }

        public static Denied fromException(ApiLinkException ex) {
            Objects.requireNonNull(ex, "ex must not be null");
            return new Denied(ex.errorCode(), ex.getMessage(), ex.retryable(), ex.retryAfterSeconds());
        }
    }
}
