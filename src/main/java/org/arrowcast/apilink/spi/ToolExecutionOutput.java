package org.arrowcast.apilink.spi;

import java.util.OptionalLong;

/**
 * Bounded raw HTTP execution result returned by an upstream connector before
 * response truncation and PII redaction.
 */
public record ToolExecutionOutput(
        int statusCode,
        byte[] rawBodyBytes,
        String contentType,
        String upstreamRequestId,
        OptionalLong retryAfterSeconds
) {

    public ToolExecutionOutput {
        rawBodyBytes = rawBodyBytes == null ? new byte[0] : rawBodyBytes.clone();
        retryAfterSeconds = retryAfterSeconds == null ? OptionalLong.empty() : retryAfterSeconds;
    }

    @Override
    public byte[] rawBodyBytes() {
        return rawBodyBytes.clone();
    }
}
