package org.arrowcast.apilink.spi;

/**
 * Authenticated encryption SPI for protecting OAuth 2.0 tokens and PKCE verifiers at rest.
 */
public interface TokenCipher {

    EncryptedPayload encrypt(String keyId, byte[] plaintext, String aad);

    byte[] decrypt(String keyId, byte[] iv, byte[] ciphertext, String aad);

    record EncryptedPayload(String keyId, byte[] iv, byte[] ciphertext) {

        public EncryptedPayload {
            if (keyId == null || keyId.isBlank()) {
                throw new IllegalArgumentException("keyId must not be blank");
            }
            if (iv == null || iv.length == 0) {
                throw new IllegalArgumentException("iv must not be empty");
            }
            if (ciphertext == null || ciphertext.length == 0) {
                throw new IllegalArgumentException("ciphertext must not be empty");
            }
            iv = iv.clone();
            ciphertext = ciphertext.clone();
        }

        @Override
        public byte[] iv() {
            return iv.clone();
        }

        @Override
        public byte[] ciphertext() {
            return ciphertext.clone();
        }

        @Override
        public String toString() {
            return "EncryptedPayload[keyId=" + keyId + ", ivBytes=" + iv.length + ", ciphertextBytes=" + ciphertext.length + "]";
        }
    }
}
