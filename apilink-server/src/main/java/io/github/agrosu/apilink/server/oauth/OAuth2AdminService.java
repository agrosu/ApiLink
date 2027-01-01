package io.github.agrosu.apilink.server.oauth;

import java.time.Instant;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

import io.github.agrosu.apilink.config.ApiLinkProperties;
import io.github.agrosu.apilink.gateway.AuditLogger;
import io.github.agrosu.apilink.oauth.OAuth2TokenCoordinator;
import io.github.agrosu.apilink.spi.OAuthTokenStatusRecord;
import io.github.agrosu.apilink.spi.OwnerServiceKey;
import io.github.agrosu.apilink.spi.TokenVault;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Service;

@Service
@ConditionalOnProperty(prefix = "apilink.oauth", name = "enabled", havingValue = "true")
public class OAuth2AdminService {

	private final ApiLinkProperties properties;

	private final TokenVault tokenVault;

	private final OAuth2TokenCoordinator tokenCoordinator;

	private final OAuth2KeyRotationService keyRotationService;

	private final AuditLogger auditLogger;

	public OAuth2AdminService(ApiLinkProperties properties, TokenVault tokenVault,
			OAuth2TokenCoordinator tokenCoordinator, OAuth2KeyRotationService keyRotationService,
			AuditLogger auditLogger) {
		this.properties = Objects.requireNonNull(properties, "properties must not be null");
		this.tokenVault = Objects.requireNonNull(tokenVault, "tokenVault must not be null");
		this.tokenCoordinator = Objects.requireNonNull(tokenCoordinator, "tokenCoordinator must not be null");
		this.keyRotationService = Objects.requireNonNull(keyRotationService, "keyRotationService must not be null");
		this.auditLogger = Objects.requireNonNull(auditLogger, "auditLogger must not be null");
	}

	public OAuth2SetupController.OAuthStatusResponse getOAuthStatus() {
		String activeKeyId = properties.oauth().activeKeyId();
		String ownerId = OwnerServiceKey.DEFAULT_OWNER_ID;

		Map<String, OAuthTokenStatusRecord> storedByService = new LinkedHashMap<>();
		for (OAuthTokenStatusRecord record : tokenVault.findAllTokenStatusesByOwner(ownerId)) {
			storedByService.put(record.serviceId(), record);
		}

		List<OAuth2SetupController.OAuthServiceStatus> services = properties.services()
			.entrySet()
			.stream()
			.filter(entry -> entry.getValue() != null && entry.getValue().auth() != null
					&& entry.getValue().auth().isOAuth2AuthorizationCode())
			.sorted(Comparator.comparing(Map.Entry::getKey))
			.map(entry -> toServiceStatus(entry.getKey(), storedByService.get(entry.getKey()), activeKeyId))
			.toList();

		return new OAuth2SetupController.OAuthStatusResponse(ownerId, activeKeyId, services);
	}

	public UnlinkOutcome unlinkService(String serviceId, String correlationId) {
		ApiLinkProperties.ServiceConfig service = properties.services().get(serviceId);
		if (service == null) {
			return new UnlinkOutcome.UnknownService(serviceId);
		}
		if (service.auth() == null || !service.auth().isOAuth2AuthorizationCode()) {
			return new UnlinkOutcome.NotAuthCodeService();
		}

		OwnerServiceKey key = OwnerServiceKey.forDefaultOwner(serviceId);
		Optional<TokenVault.DeleteResult> maybeDeleted = tokenCoordinator.tryExecuteWithKeyLock(key, () -> {
			TokenVault.DeleteResult result = tokenVault.deleteTokenAndPendingFlows(key);
			tokenCoordinator.clearForceRefreshEpoch(key);
			return result;
		});
		if (maybeDeleted.isEmpty()) {
			return new UnlinkOutcome.LockBusy();
		}

		TokenVault.DeleteResult deleted = maybeDeleted.get();
		auditLogger.logOAuthUnlinked(key.ownerId(), serviceId, deleted.tokensDeleted(), deleted.pendingFlowsDeleted(),
				correlationId);
		return new UnlinkOutcome.Unlinked(key.ownerId(), serviceId, deleted.tokensDeleted(),
				deleted.pendingFlowsDeleted());
	}

	public KeyRotationReport rotateEncryptionKeys(String correlationId) {
		String activeKeyId = properties.oauth().activeKeyId();
		OAuth2KeyRotationService.KeyRotationCounts counts = keyRotationService.rotateToKey(activeKeyId);
		auditLogger.logOAuthKeysRotated(activeKeyId, counts.rotatedCount(), counts.skippedCount(), counts.failedCount(),
				correlationId);
		return new KeyRotationReport(activeKeyId, counts.rotatedCount(), counts.skippedCount(), counts.failedCount());
	}

	private static OAuth2SetupController.OAuthServiceStatus toServiceStatus(String serviceId,
			OAuthTokenStatusRecord row, String activeKeyId) {
		if (row == null) {
			return new OAuth2SetupController.OAuthServiceStatus(serviceId, "UNLINKED", null, false, false, null, null,
					null, null, null, null, null, null, null);
		}
		return new OAuth2SetupController.OAuthServiceStatus(serviceId, row.status().name(), row.keyId(),
				!Objects.equals(activeKeyId, row.keyId()), row.hasRefreshToken(), row.tokenType(), row.scopes(),
				formatInstant(row.accessTokenExpiresAt()), formatInstant(row.refreshTokenExpiresAt()),
				row.lastErrorCode(), row.version(), formatInstant(row.updatedAt()),
				formatInstant(row.lastRefreshedAt()), row.consecutiveRefreshFailures());
	}

	private static String formatInstant(Instant instant) {
		return instant == null ? null : instant.toString();
	}

	public record KeyRotationReport(String activeKeyId, int rotatedCount, int skippedCount, int failedCount) {
	}

	public sealed interface UnlinkOutcome permits UnlinkOutcome.Unlinked, UnlinkOutcome.UnknownService,
			UnlinkOutcome.NotAuthCodeService, UnlinkOutcome.LockBusy {

		record Unlinked(String ownerId, String serviceId, int tokensDeleted,
				int pendingFlowsDeleted) implements UnlinkOutcome {
		}

		record UnknownService(String serviceId) implements UnlinkOutcome {
		}

		record NotAuthCodeService() implements UnlinkOutcome {
		}

		record LockBusy() implements UnlinkOutcome {
		}

	}

}
