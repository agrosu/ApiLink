package org.arrowcast.apilink.http;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.Arrays;
import java.util.concurrent.atomic.AtomicBoolean;

import org.junit.jupiter.api.Test;

class BoundedStreamReaderTest {

    private final BoundedStreamReader reader = new BoundedStreamReader();

    @Test
    void passesAtExactOneMibBoundary() throws Exception {
        byte[] exact = new byte[BoundedStreamReader.DEFAULT_MAX_BYTES];
        Arrays.fill(exact, (byte) 'a');

        byte[] read = reader.read(new ByteArrayInputStream(exact), exact.length, BoundedStreamReader.DEFAULT_MAX_BYTES);

        assertThat(read).hasSize(BoundedStreamReader.DEFAULT_MAX_BYTES);
        assertThat(read).isEqualTo(exact);
    }

    @Test
    void abortsAtOneMibPlusOneByte() {
        byte[] oversized = new byte[BoundedStreamReader.DEFAULT_MAX_BYTES + 1];
        Arrays.fill(oversized, (byte) 'b');

        assertThatThrownBy(() -> reader.read(
                new ByteArrayInputStream(oversized), -1L, BoundedStreamReader.DEFAULT_MAX_BYTES))
                .isInstanceOf(ResponseTooLargeException.class)
                .hasMessageContaining("1048576");
    }

    @Test
    void fastFailsOnOversizedContentLengthWithoutReadingStream() {
        AtomicBoolean streamTouched = new AtomicBoolean(false);
        InputStream trackingStream = new InputStream() {
            @Override
            public int read() throws IOException {
                streamTouched.set(true);
                return -1;
            }
        };

        assertThatThrownBy(() -> reader.read(
                trackingStream, BoundedStreamReader.DEFAULT_MAX_BYTES + 1L, BoundedStreamReader.DEFAULT_MAX_BYTES))
                .isInstanceOf(ResponseTooLargeException.class);
        assertThat(streamTouched.get()).isFalse();
    }

    @Test
    void abortsWhenActualStreamExceedsLyingContentLengthHeader() {
        byte[] oversized = new byte[BoundedStreamReader.DEFAULT_MAX_BYTES + 1];

        assertThatThrownBy(() -> reader.read(
                new ByteArrayInputStream(oversized), 128L, BoundedStreamReader.DEFAULT_MAX_BYTES))
                .isInstanceOf(ResponseTooLargeException.class);
    }

    @Test
    void handlesEmptyAndNullStreamsCleanly() throws Exception {
        assertThat(reader.read(new ByteArrayInputStream(new byte[0]), 0L, BoundedStreamReader.DEFAULT_MAX_BYTES))
                .isEmpty();
        assertThat(reader.read(null, -1L, BoundedStreamReader.DEFAULT_MAX_BYTES))
                .isEmpty();
    }
}
