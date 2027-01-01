package io.github.agrosu.apilink.server.oauth;

import java.time.Clock;
import java.util.Objects;
import java.util.Optional;
import java.util.function.Function;

import io.github.agrosu.apilink.oauth.OAuth2TokenClient;
import io.github.agrosu.apilink.oauth.OAuth2TokenCoordinator;
import io.github.agrosu.apilink.oauth.OAuth2TokenCrypto;
import io.github.agrosu.apilink.spi.OAuthTokenRecord;
import io.github.agrosu.apilink.spi.OwnerServiceKey;
import io.github.agrosu.apilink.spi.PendingFlowRecord;
import io.github.agrosu.apilink.spi.TokenCipher;
import io.github.agrosu.apilink.spi.TokenVault;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Service;

@Service
@ConditionalOnProperty(prefix = "apilink.oauth", name = "enabled", havingValue = "true")
public class OAuth2PendingFlowStore {

	private final TokenVault tokenVault;

	private final TokenCipher tokenCipher;

	private final OAuth2TokenCoordinator tokenCoordinator;

	private final Clock clock;

	@Autowired
	public OAuth2PendingFlowStore(TokenVault tokenVault, TokenCipher tokenCipher,
			OAuth2TokenCoordinator tokenCoordinator) {
		this(tokenVault, tokenCipher, tokenCoordinator, Clock.systemUTC());
	}

	OAuth2PendingFlowStore(TokenVault tokenVault, TokenCipher tokenCipher, OAuth2TokenCoordinator tokenCoordinator,
			Clock clock) {
		this.tokenVault = Objects.requireNonNull(tokenVault, "tokenVault must not be null");
		this.tokenCipher = Objects.requireNonNull(tokenCipher, "tokenCipher must not be null");
		this.tokenCoordinator = Objects.requireNonNull(tokenCoordinator, "tokenCoordinator must not be null");
		this.clock = Objects.requireNonNull(clock, "clock must not be null");
	}

	public void insertPendingFlow(PendingFlowRecord record) {
		tokenVault.insertPendingFlow(record);
	}

	public Optional<PendingFlowRecord> consumeLaunchTicket(String launchTicketHash,
			Function<PendingFlowRecord, PendingFlowRecord> binder) {
		return tokenVault.consumeLaunchTicket(launchTicketHash, binder);
	}

	public Optional<PendingFlowRecord> consumePendingState(String stateHash, String serviceId,
			String browserBindingHash) {
		return tokenVault.consumePendingState(stateHash, serviceId, browserBindingHash);
	}

	public boolean deletePendingStateIfPresent(String stateHash, String serviceId, String browserBindingHash) {
		return tokenVault.deletePendingStateIfPresent(stateHash, serviceId, browserBindingHash);
	}

	public TokenCipher.EncryptedPayload encryptPkceVerifier(String keyId, String ownerId, String serviceId,
			String stateHash, String verifier) {
		return OAuth2TokenCrypto.encryptUtf8(tokenCipher, keyId, verifier,
				TokenCipher.pkceVerifierAad(ownerId, serviceId, stateHash));
	}

	public String decryptPkceVerifier(PendingFlowRecord flow) {
		if (!flow.hasPkceVerifier()) {
			return null;
		}
		return OAuth2TokenCrypto.decryptUtf8(tokenCipher, flow.keyId(), flow.pkceVerifierIv(), flow.pkceVerifierCt(),
				TokenCipher.pkceVerifierAad(flow.ownerId(), flow.serviceId(), flow.stateHash()));
	}

	public boolean encryptAndStoreInitialToken(String ownerId, String serviceId, String activeKeyId,
			OAuth2TokenClient.TokenResponse tokenResponse) {
		OAuth2TokenCrypto.EncryptedTokenPair encrypted = OAuth2TokenCrypto.encryptTokenPair(tokenCipher, activeKeyId,
				ownerId, serviceId, tokenResponse.accessToken(), tokenResponse.refreshToken());
		OAuthTokenRecord tokenRecord = new OAuthTokenRecord(ownerId, serviceId, OAuthTokenRecord.Status.ACTIVE,
				activeKeyId, encrypted.access().iv(), encrypted.access().ciphertext(), encrypted.refreshIv(),
				encrypted.refreshCiphertext(), tokenResponse.tokenType(), tokenResponse.scopes(),
				tokenResponse.accessTokenExpiresAt(), tokenResponse.refreshTokenExpiresAt(), null, 0L, clock.instant());

		OwnerServiceKey key = new OwnerServiceKey(ownerId, serviceId);
		return tokenCoordinator.tryExecuteWithKeyLock(key, () -> {
			tokenVault.upsertInitialToken(tokenRecord);
			tokenCoordinator.clearForceRefreshEpoch(key);
			return Boolean.TRUE;
		}).isPresent();
	}

}
