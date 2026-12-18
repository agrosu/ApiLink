package io.github.agrosu.apilink.spi;

import java.util.Arrays;
import java.util.Objects;

/**
 * Authenticated encryption SPI for protecting OAuth 2.0 tokens and PKCE verifiers at
 * rest.
 */
public interface TokenCipher {

	EncryptedPayload encrypt(String keyId, byte[] plaintext, String aad);

	byte[] decrypt(String keyId, byte[] iv, byte[] ciphertext, String aad);

	static String accessTokenAad(String ownerId, String serviceId) {
		return ownerId + "|" + serviceId + "|access_token";
	}

	static String refreshTokenAad(String ownerId, String serviceId) {
		return ownerId + "|" + serviceId + "|refresh_token";
	}

	static String pkceVerifierAad(String ownerId, String serviceId, String stateHash) {
		return ownerId + "|" + serviceId + "|pkce_verifier|" + stateHash;
	}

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
		public boolean equals(Object o) {
			if (this == o) {
				return true;
			}
			if (!(o instanceof EncryptedPayload other)) {
				return false;
			}
			return Objects.equals(keyId, other.keyId) && Arrays.equals(iv, other.iv)
					&& Arrays.equals(ciphertext, other.ciphertext);
		}

		@Override
		public int hashCode() {
			int result = Objects.hashCode(keyId);
			result = 31 * result + Arrays.hashCode(iv);
			result = 31 * result + Arrays.hashCode(ciphertext);
			return result;
		}

		@Override
		public String toString() {
			return "EncryptedPayload[keyId=" + keyId + ", ivBytes=" + iv.length + ", ciphertextBytes="
					+ ciphertext.length + "]";
		}
	}

}
