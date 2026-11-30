package org.arrowcast.apilink.oauth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Map;

import org.arrowcast.apilink.spi.TokenCipher;
import org.junit.jupiter.api.Test;

class AesGcmKeyRingTokenCipherTest {

    private static final String KEY_V1 = Base64.getEncoder()
            .encodeToString("0123456789abcdef0123456789abcdef".getBytes(StandardCharsets.UTF_8));
    private static final String KEY_V2 = Base64.getEncoder()
            .encodeToString("fedcba9876543210fedcba9876543210".getBytes(StandardCharsets.UTF_8));

    private final AesGcmKeyRingTokenCipher cipher = new AesGcmKeyRingTokenCipher(
            Map.of("v1", KEY_V1, "v2", KEY_V2));

    @Test
    void encryptsAndDecryptsWithFreshRandomIvPerWrite() {
        byte[] plaintext = "oauth-secret-access-token".getBytes(StandardCharsets.UTF_8);
        String aad = AesGcmKeyRingTokenCipher.accessTokenAad("default", "shop");

        TokenCipher.EncryptedPayload first = cipher.encrypt("v1", plaintext, aad);
        TokenCipher.EncryptedPayload second = cipher.encrypt("v1", plaintext, aad);

        assertThat(first.iv()).hasSize(AesGcmKeyRingTokenCipher.IV_LENGTH_BYTES);
        assertThat(first.iv()).isNotEqualTo(second.iv());
        assertThat(first.ciphertext()).isNotEqualTo(second.ciphertext());

        assertThat(cipher.decrypt("v1", first.iv(), first.ciphertext(), aad)).isEqualTo(plaintext);
        assertThat(cipher.decrypt("v1", second.iv(), second.ciphertext(), aad)).isEqualTo(plaintext);
    }

    @Test
    void supportsVersionedKeyRotationAndRejectsUnknownKeyId() {
        byte[] plaintext = "rotated-refresh-token".getBytes(StandardCharsets.UTF_8);
        String aad = AesGcmKeyRingTokenCipher.refreshTokenAad("default", "shop");

        TokenCipher.EncryptedPayload v1Payload = cipher.encrypt("v1", plaintext, aad);
        byte[] decryptedV1 = cipher.decrypt("v1", v1Payload.iv(), v1Payload.ciphertext(), aad);
        TokenCipher.EncryptedPayload v2Payload = cipher.encrypt("v2", decryptedV1, aad);

        assertThat(cipher.decrypt("v2", v2Payload.iv(), v2Payload.ciphertext(), aad)).isEqualTo(plaintext);
        assertThatThrownBy(() -> cipher.decrypt("v2", v1Payload.iv(), v1Payload.ciphertext(), aad))
                .isInstanceOf(SecurityException.class);
        assertThatThrownBy(() -> cipher.encrypt("v999", plaintext, aad))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void rejectsTamperedCiphertextAndMismatchedAad() {
        byte[] plaintext = "pkce-code-verifier-secret".getBytes(StandardCharsets.UTF_8);
        String aad = AesGcmKeyRingTokenCipher.pkceVerifierAad("default", "shop", "abc123");
        TokenCipher.EncryptedPayload payload = cipher.encrypt("v1", plaintext, aad);

        byte[] tampered = payload.ciphertext();
        tampered[0] ^= 0x01;

        assertThatThrownBy(() -> cipher.decrypt("v1", payload.iv(), tampered, aad))
                .isInstanceOf(SecurityException.class);

        String wrongServiceAad = AesGcmKeyRingTokenCipher.pkceVerifierAad("default", "other", "abc123");
        assertThatThrownBy(() -> cipher.decrypt("v1", payload.iv(), payload.ciphertext(), wrongServiceAad))
                .isInstanceOf(SecurityException.class);
    }
}
