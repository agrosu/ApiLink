package org.arrowcast.apilink.spi;

import java.util.Arrays;
import java.util.Objects;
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

    @Override
    public boolean equals(Object o) {
        if (this == o) {
            return true;
        }
        if (!(o instanceof ToolExecutionOutput other)) {
            return false;
        }
        return statusCode == other.statusCode
                && Arrays.equals(rawBodyBytes, other.rawBodyBytes)
                && Objects.equals(contentType, other.contentType)
                && Objects.equals(upstreamRequestId, other.upstreamRequestId)
                && Objects.equals(retryAfterSeconds, other.retryAfterSeconds);
    }

    @Override
    public int hashCode() {
        int result = Objects.hash(statusCode, contentType, upstreamRequestId, retryAfterSeconds);
        result = 31 * result + Arrays.hashCode(rawBodyBytes);
        return result;
    }

    @Override
    public String toString() {
        return "ToolExecutionOutput[statusCode=" + statusCode
                + ", rawBodyBytes=" + rawBodyBytes.length + "B"
                + ", contentType=" + contentType
                + ", upstreamRequestId=" + upstreamRequestId
                + ", retryAfterSeconds=" + retryAfterSeconds + "]";
    }
}
