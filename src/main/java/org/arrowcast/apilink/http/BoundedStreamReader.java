package org.arrowcast.apilink.http;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;

/**
 * Reads an upstream response {@link InputStream} into memory with a strict byte ceiling
 * (default {@code 1 MiB = 1,048,576} bytes), aborting immediately with
 * {@link ResponseTooLargeException} on the first byte beyond the cap or when a
 * {@code Content-Length} header exceeds the cap.
 */
public final class BoundedStreamReader {

    public static final int DEFAULT_MAX_BYTES = 1_048_576;
    private static final int CHUNK_SIZE = 8_192;

    public byte[] read(InputStream inputStream, int maxBytes) throws IOException {
        return read(inputStream, -1L, maxBytes);
    }

    public byte[] read(InputStream inputStream, long contentLengthHeader, int maxBytes) throws IOException {
        if (maxBytes < 0) {
            throw new IllegalArgumentException("maxBytes must be >= 0");
        }
        if (contentLengthHeader > maxBytes) {
            throw new ResponseTooLargeException(
                    "Upstream Content-Length (" + contentLengthHeader + " bytes) exceeds hard limit of "
                            + maxBytes + " bytes",
                    maxBytes
            );
        }
        if (inputStream == null) {
            return new byte[0];
        }

        int initialCapacity = (contentLengthHeader > 0 && contentLengthHeader <= 65_536)
                ? (int) contentLengthHeader
                : Math.min(CHUNK_SIZE, Math.max(256, maxBytes));
        ByteArrayOutputStream buffer = new ByteArrayOutputStream(initialCapacity);
        byte[] chunk = new byte[CHUNK_SIZE];
        int totalRead = 0;

        while (true) {
            int remaining = maxBytes - totalRead;
            if (remaining == 0) {
                int extra = inputStream.read();
                if (extra != -1) {
                    throw new ResponseTooLargeException(
                            "Upstream response exceeded hard limit of " + maxBytes + " bytes",
                            maxBytes
                    );
                }
                break;
            }
            int toRead = Math.min(chunk.length, remaining);
            int bytesRead = inputStream.read(chunk, 0, toRead);
            if (bytesRead == -1) {
                break;
            }
            buffer.write(chunk, 0, bytesRead);
            totalRead += bytesRead;
        }
        return buffer.toByteArray();
    }
}
