package io.github.agrosu.apilink.oauth;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Arrays;
import java.util.Objects;

import io.github.agrosu.apilink.spi.OAuthTokenRecord;
import io.github.agrosu.apilink.spi.TokenCipher;
import io.github.agrosu.apilink.spi.TokenCipher.EncryptedPayload;
import org.jspecify.annotations.Nullable;

public final class OAuth2TokenCrypto {

	private OAuth2TokenCrypto() {
	}

	public static TokenCipher.EncryptedPayload encryptUtf8(TokenCipher cipher, String keyId, String plaintext,
			String aad) {
		Objects.requireNonNull(cipher, "cipher must not be null");
		Objects.requireNonNull(plaintext, "plaintext must not be null");
		byte[] bytes = plaintext.getBytes(StandardCharsets.UTF_8);
		try {
			return cipher.encrypt(keyId, bytes, aad);
		}
		finally {
			Arrays.fill(bytes, (byte) 0);
		}
	}

	public static String decryptUtf8(TokenCipher cipher, String keyId, byte[] iv, byte[] ciphertext, String aad) {
		Objects.requireNonNull(cipher, "cipher must not be null");
		byte[] plaintext = cipher.decrypt(keyId, iv, ciphertext, aad);
		try {
			return new String(plaintext, StandardCharsets.UTF_8);
		}
		finally {
			Arrays.fill(plaintext, (byte) 0);
		}
	}

	public static EncryptedTokenPair encryptTokenPair(TokenCipher cipher, String keyId, String ownerId,
			String serviceId, String accessToken, @Nullable String refreshToken) {
		TokenCipher.EncryptedPayload encryptedAccess = encryptUtf8(cipher, keyId, accessToken,
				TokenCipher.accessTokenAad(ownerId, serviceId));
		TokenCipher.EncryptedPayload encryptedRefresh = null;
		if (refreshToken != null && !refreshToken.isBlank()) {
			encryptedRefresh = encryptUtf8(cipher, keyId, refreshToken,
					TokenCipher.refreshTokenAad(ownerId, serviceId));
		}
		return new EncryptedTokenPair(encryptedAccess, encryptedRefresh);
	}

	public static OAuthTokenRecord reencryptTokenRecord(TokenCipher cipher, OAuthTokenRecord current,
			String targetKeyId, Instant now) {
		Objects.requireNonNull(cipher, "cipher must not be null");
		Objects.requireNonNull(current, "current must not be null");
		byte[] accessPlaintext = null;
		byte[] refreshPlaintext = null;
		try {
			String accessAad = TokenCipher.accessTokenAad(current.ownerId(), current.serviceId());
			accessPlaintext = cipher.decrypt(current.keyId(), current.accessTokenIv(), current.accessTokenCt(),
					accessAad);
			TokenCipher.EncryptedPayload reencryptedAccess = cipher.encrypt(targetKeyId, accessPlaintext, accessAad);

			byte[] refreshIv = null;
			byte[] refreshCt = null;
			if (current.hasRefreshToken()) {
				String refreshAad = TokenCipher.refreshTokenAad(current.ownerId(), current.serviceId());
				refreshPlaintext = cipher.decrypt(current.keyId(), current.refreshTokenIv(), current.refreshTokenCt(),
						refreshAad);
				TokenCipher.EncryptedPayload reencryptedRefresh = cipher.encrypt(targetKeyId, refreshPlaintext,
						refreshAad);
				refreshIv = reencryptedRefresh.iv();
				refreshCt = reencryptedRefresh.ciphertext();
			}

			return new OAuthTokenRecord(current.ownerId(), current.serviceId(), current.status(), targetKeyId,
					reencryptedAccess.iv(), reencryptedAccess.ciphertext(), refreshIv, refreshCt, current.tokenType(),
					current.scopes(), current.accessTokenExpiresAt(), current.refreshTokenExpiresAt(),
					current.lastErrorCode(), current.version(), now);
		}
		finally {
			zeroBytes(accessPlaintext);
			zeroBytes(refreshPlaintext);
		}
	}

	private static void zeroBytes(byte @Nullable [] bytes) {
		if (bytes != null) {
			Arrays.fill(bytes, (byte) 0);
		}
	}

	public record EncryptedTokenPair(EncryptedPayload access, @Nullable EncryptedPayload refresh) {

		public byte @Nullable [] refreshIv() {
			return refresh == null ? null : refresh.iv();
		}

		public byte @Nullable [] refreshCiphertext() {
			return refresh == null ? null : refresh.ciphertext();
		}
	}

}
