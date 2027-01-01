package io.github.agrosu.apilink.server.oauth;

import java.time.Clock;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

import io.github.agrosu.apilink.oauth.OAuth2TokenCoordinator;
import io.github.agrosu.apilink.oauth.OAuth2TokenCrypto;
import io.github.agrosu.apilink.spi.OAuthTokenRecord;
import io.github.agrosu.apilink.spi.OwnerServiceKey;
import io.github.agrosu.apilink.spi.TokenCipher;
import io.github.agrosu.apilink.spi.TokenVault;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Service;

@Service
@ConditionalOnProperty(prefix = "apilink.oauth", name = "enabled", havingValue = "true")
public class OAuth2KeyRotationService {

	public static final int KEY_ROTATION_BATCH_SIZE = 100;

	private final TokenVault tokenVault;

	private final TokenCipher tokenCipher;

	private final OAuth2TokenCoordinator tokenCoordinator;

	private final Clock clock;

	@Autowired
	public OAuth2KeyRotationService(TokenVault tokenVault, TokenCipher tokenCipher,
			OAuth2TokenCoordinator tokenCoordinator) {
		this(tokenVault, tokenCipher, tokenCoordinator, Clock.systemUTC());
	}

	OAuth2KeyRotationService(TokenVault tokenVault, TokenCipher tokenCipher, OAuth2TokenCoordinator tokenCoordinator,
			Clock clock) {
		this.tokenVault = Objects.requireNonNull(tokenVault, "tokenVault must not be null");
		this.tokenCipher = Objects.requireNonNull(tokenCipher, "tokenCipher must not be null");
		this.tokenCoordinator = Objects.requireNonNull(tokenCoordinator, "tokenCoordinator must not be null");
		this.clock = Objects.requireNonNull(clock, "clock must not be null");
	}

	public KeyRotationCounts rotateToKey(String activeKeyId) {
		int rotatedCount = 0;
		int skippedCount = 0;
		int failedCount = 0;

		String afterOwnerId = "";
		String afterServiceId = "";
		boolean interrupted = false;
		while (!interrupted) {
			List<OAuthTokenRecord> batch = tokenVault.findTokensNotUsingKey(activeKeyId, afterOwnerId, afterServiceId,
					KEY_ROTATION_BATCH_SIZE);
			if (batch.isEmpty()) {
				break;
			}
			for (OAuthTokenRecord row : batch) {
				afterOwnerId = row.ownerId();
				afterServiceId = row.serviceId();
				OwnerServiceKey key = new OwnerServiceKey(row.ownerId(), row.serviceId());
				Optional<RotationOutcome> outcome = tokenCoordinator.tryExecuteWithKeyLock(key,
						() -> rotateSingleToken(key, activeKeyId));
				if (outcome.isEmpty()) {
					skippedCount++;
					if (Thread.currentThread().isInterrupted()) {
						interrupted = true;
						break;
					}
					continue;
				}
				switch (outcome.get()) {
					case ROTATED -> rotatedCount++;
					case SKIPPED -> skippedCount++;
					case FAILED -> failedCount++;
				}
			}
			if (batch.size() < KEY_ROTATION_BATCH_SIZE) {
				break;
			}
		}
		return new KeyRotationCounts(rotatedCount, skippedCount, failedCount);
	}

	private RotationOutcome rotateSingleToken(OwnerServiceKey key, String activeKeyId) {
		try {
			Optional<OAuthTokenRecord> currentOpt = tokenVault.findToken(key);
			if (currentOpt.isEmpty()) {
				return RotationOutcome.SKIPPED;
			}
			OAuthTokenRecord current = currentOpt.get();
			if (activeKeyId.equals(current.keyId())) {
				return RotationOutcome.SKIPPED;
			}

			OAuthTokenRecord updated = OAuth2TokenCrypto.reencryptTokenRecord(tokenCipher, current, activeKeyId,
					clock.instant());
			return tokenVault.reencryptToken(updated, current.version(), current.keyId()) ? RotationOutcome.ROTATED
					: RotationOutcome.SKIPPED;
		}
		catch (RuntimeException ex) {
			return RotationOutcome.FAILED;
		}
	}

	public record KeyRotationCounts(int rotatedCount, int skippedCount, int failedCount) {
	}

	private enum RotationOutcome {

		ROTATED, SKIPPED, FAILED

	}

}
