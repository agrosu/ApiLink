package org.arrowcast.apilink.oauth;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import org.arrowcast.apilink.config.ApiLinkProperties;
import org.arrowcast.apilink.spi.TokenCipher;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Component;

/**
 * {@link TokenCipher} backed by an in-memory versioned AES-256-GCM key ring
 * ({@code AES/GCM/NoPadding}, 128-bit auth tag, fresh 96-bit {@link SecureRandom} IV
 * per write, and UTF-8 canonical AAD binding).
 */
@Component
@ConditionalOnProperty(prefix = "apilink.oauth", name = "enabled", havingValue = "true")
public class AesGcmKeyRingTokenCipher implements TokenCipher {

    public static final String TRANSFORMATION = "AES/GCM/NoPadding";
    public static final int IV_LENGTH_BYTES = 12;
    public static final int TAG_LENGTH_BITS = 128;
    public static final int KEY_LENGTH_BYTES = 32;

    private final Map<String, SecretKey> keyRing;
    private final SecureRandom secureRandom;

    @Autowired
    public AesGcmKeyRingTokenCipher(ApiLinkProperties properties) {
        this(decodeKeys(properties.oauth().encryptionKeys()), new SecureRandom());
    }

    public AesGcmKeyRingTokenCipher(Map<String, String> encodedKeys) {
        this(decodeKeys(encodedKeys), new SecureRandom());
    }

    AesGcmKeyRingTokenCipher(Map<String, SecretKey> keyRing, SecureRandom secureRandom) {
        this.keyRing = Collections.unmodifiableMap(new LinkedHashMap<>(
                Objects.requireNonNull(keyRing, "keyRing must not be null")));
        this.secureRandom = Objects.requireNonNull(secureRandom, "secureRandom must not be null");
    }

    @Override
    public EncryptedPayload encrypt(String keyId, byte[] plaintext, String aad) {
        SecretKey key = resolveKey(keyId);
        Objects.requireNonNull(plaintext, "plaintext must not be null");
        if (aad == null || aad.isBlank()) {
            throw new IllegalArgumentException("aad must not be blank");
        }

        byte[] iv = new byte[IV_LENGTH_BYTES];
        secureRandom.nextBytes(iv);

        try {
            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(TAG_LENGTH_BITS, iv));
            cipher.updateAAD(aad.getBytes(StandardCharsets.UTF_8));
            byte[] ciphertext = cipher.doFinal(plaintext);
            return new EncryptedPayload(keyId, iv, ciphertext);
        } catch (GeneralSecurityException ex) {
            throw new IllegalStateException("Failed to encrypt token payload", ex);
        }
    }

    @Override
    public byte[] decrypt(String keyId, byte[] iv, byte[] ciphertext, String aad) {
        SecretKey key = resolveKey(keyId);
        if (iv == null || iv.length != IV_LENGTH_BYTES) {
            throw new IllegalArgumentException("AES-GCM IV must be exactly " + IV_LENGTH_BYTES + " bytes");
        }
        if (ciphertext == null || ciphertext.length == 0) {
            throw new IllegalArgumentException("ciphertext must not be empty");
        }
        if (aad == null || aad.isBlank()) {
            throw new IllegalArgumentException("aad must not be blank");
        }

        try {
            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(TAG_LENGTH_BITS, iv));
            cipher.updateAAD(aad.getBytes(StandardCharsets.UTF_8));
            return cipher.doFinal(ciphertext);
        } catch (GeneralSecurityException ex) {
            throw new SecurityException("Failed to decrypt or authenticate token payload for keyId=" + keyId, ex);
        }
    }

    public static String accessTokenAad(String ownerId, String serviceId) {
        return ownerId + "|" + serviceId + "|access_token";
    }

    public static String refreshTokenAad(String ownerId, String serviceId) {
        return ownerId + "|" + serviceId + "|refresh_token";
    }

    public static String pkceVerifierAad(String ownerId, String serviceId, String stateHash) {
        return ownerId + "|" + serviceId + "|pkce_verifier|" + stateHash;
    }

    private SecretKey resolveKey(String keyId) {
        if (keyId == null || keyId.isBlank()) {
            throw new IllegalArgumentException("keyId must not be blank");
        }
        SecretKey key = keyRing.get(keyId);
        if (key == null) {
            throw new IllegalArgumentException("Unknown encryption keyId: " + keyId);
        }
        return key;
    }

    private static Map<String, SecretKey> decodeKeys(Map<String, String> encodedKeys) {
        Objects.requireNonNull(encodedKeys, "encodedKeys must not be null");
        Map<String, SecretKey> decoded = new LinkedHashMap<>();
        for (Map.Entry<String, String> entry : encodedKeys.entrySet()) {
            String keyId = entry.getKey();
            String base64 = entry.getValue();
            if (keyId == null || keyId.isBlank() || base64 == null || base64.isBlank()) {
                continue;
            }
            byte[] raw = Base64.getDecoder().decode(base64.trim());
            try {
                if (raw.length != KEY_LENGTH_BYTES) {
                    throw new IllegalArgumentException("Encryption key '" + keyId + "' must be exactly 32 bytes");
                }
                decoded.put(keyId, new SecretKeySpec(raw, "AES"));
            } finally {
                Arrays.fill(raw, (byte) 0);
            }
        }
        return decoded;
    }
}
