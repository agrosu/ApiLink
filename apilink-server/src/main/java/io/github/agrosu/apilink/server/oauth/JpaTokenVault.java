package io.github.agrosu.apilink.server.oauth;

import java.time.Clock;
import java.time.Instant;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.function.Function;

import io.github.agrosu.apilink.spi.OAuthTokenRecord;
import io.github.agrosu.apilink.spi.OAuthTokenStatusRecord;
import io.github.agrosu.apilink.spi.OwnerServiceKey;
import io.github.agrosu.apilink.spi.PendingFlowRecord;
import io.github.agrosu.apilink.spi.TokenVault;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.data.domain.PageRequest;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Transactional;

@Repository
@ConditionalOnProperty(prefix = "apilink.oauth", name = "enabled", havingValue = "true")
public class JpaTokenVault implements TokenVault {

	private static final int EXPIRED_CLEANUP_BATCH_LIMIT = 100;

	private static final int REFRESH_CANDIDATE_LIMIT = 500;

	private final OAuthTokenJpaRepository tokenRepository;

	private final OAuthPendingFlowPersistence pendingFlowPersistence;

	private final Clock clock;

	@Autowired
	public JpaTokenVault(OAuthTokenJpaRepository tokenRepository, OAuthPendingFlowPersistence pendingFlowPersistence) {
		this(tokenRepository, pendingFlowPersistence, Clock.systemUTC());
	}

	JpaTokenVault(OAuthTokenJpaRepository tokenRepository, OAuthPendingFlowPersistence pendingFlowPersistence,
			Clock clock) {
		this.tokenRepository = Objects.requireNonNull(tokenRepository, "tokenRepository must not be null");
		this.pendingFlowPersistence = Objects.requireNonNull(pendingFlowPersistence,
				"pendingFlowPersistence must not be null");
		this.clock = Objects.requireNonNull(clock, "clock must not be null");
	}

	@Override
	@Transactional(readOnly = true)
	public Optional<OAuthTokenRecord> findToken(OwnerServiceKey key) {
		return tokenRepository.findById(OAuthTokenId.from(key)).map(OAuthTokenEntity::toRecord);
	}

	@Override
	@Transactional(readOnly = true)
	public List<OAuthTokenStatusRecord> findAllTokenStatusesByOwner(String ownerId) {
		Objects.requireNonNull(ownerId, "ownerId must not be null");
		return tokenRepository.findAllTokenStatusesByOwner(ownerId);
	}

	@Override
	@Transactional(readOnly = true)
	public Optional<OAuthTokenStatusRecord> findTokenStatus(OwnerServiceKey key) {
		Objects.requireNonNull(key, "key must not be null");
		return tokenRepository.findTokenStatus(key.ownerId(), key.serviceId());
	}

	@Override
	@Transactional(readOnly = true)
	public List<OAuthTokenStatusRecord> findRefreshCandidates() {
		return tokenRepository.findRefreshCandidates(PageRequest.ofSize(REFRESH_CANDIDATE_LIMIT));
	}

	@Override
	@Transactional(readOnly = true)
	public Optional<RefreshPosition> findRefreshScanEnd() {
		return tokenRepository.findRefreshScanEnd(PageRequest.ofSize(1)).stream().findFirst();
	}

	@Override
	@Transactional(readOnly = true)
	public List<OAuthTokenStatusRecord> findRefreshCandidates(RefreshPosition after, RefreshPosition through,
			int limit) {
		PageRequest page = PageRequest.ofSize(limit);
		if (after == null) {
			return tokenRepository.findRefreshCandidatesThrough(through.lastRefreshedAt(), through.ownerId(),
					through.serviceId(), page);
		}
		return tokenRepository.findRefreshCandidatesBetween(after.lastRefreshedAt(), after.ownerId(), after.serviceId(),
				through.lastRefreshedAt(), through.ownerId(), through.serviceId(), page);
	}

	@Override
	@Transactional
	public boolean tryClaimRefreshLease(OwnerServiceKey key, long expectedVersion, String leaseOwner, long leaseSeconds,
			boolean honorBackoff) {
		Objects.requireNonNull(key, "key must not be null");
		Objects.requireNonNull(leaseOwner, "leaseOwner must not be null");
		int boundedLeaseSeconds = clampSeconds(leaseSeconds);
		int rows = honorBackoff
				? tokenRepository.claimRefreshLeaseHonoringBackoff(key.ownerId(), key.serviceId(), expectedVersion,
						leaseOwner, boundedLeaseSeconds)
				: tokenRepository.claimRefreshLeaseIgnoringBackoff(key.ownerId(), key.serviceId(), expectedVersion,
						leaseOwner, boundedLeaseSeconds);
		return rows == 1;
	}

	@Override
	@Transactional
	public boolean releaseRefreshLease(OwnerServiceKey key, String leaseOwner, String errorCode, long backoffSeconds) {
		Objects.requireNonNull(key, "key must not be null");
		Objects.requireNonNull(leaseOwner, "leaseOwner must not be null");
		boolean failure = errorCode != null;
		String boundedError = !failure ? null : (errorCode.length() > 128 ? errorCode.substring(0, 128) : errorCode);
		int backoff = failure ? clampSeconds(backoffSeconds) : 0;
		int failureIncrement = failure ? 1 : 0;
		int rows = backoff > 0
				? tokenRepository.releaseRefreshLeaseWithBackoff(key.ownerId(), key.serviceId(), leaseOwner,
						failureIncrement, boundedError, backoff)
				: tokenRepository.releaseRefreshLeaseWithoutBackoff(key.ownerId(), key.serviceId(), leaseOwner,
						failureIncrement, boundedError);
		return rows == 1;
	}

	private static int clampSeconds(long seconds) {
		return (int) Math.min(Integer.MAX_VALUE, Math.max(0L, seconds));
	}

	@Override
	@Transactional
	public DeleteResult deleteTokenAndPendingFlows(OwnerServiceKey key) {
		Objects.requireNonNull(key, "key must not be null");
		int tokensDeleted = tokenRepository.deleteByOwnerAndService(key.ownerId(), key.serviceId());
		int pendingFlowsDeleted = pendingFlowPersistence.deleteByKey(key);
		return new DeleteResult(tokensDeleted, pendingFlowsDeleted);
	}

	@Override
	@Transactional
	public boolean saveRefreshedToken(OAuthTokenRecord updated, long expectedVersion, String leaseOwner) {
		Objects.requireNonNull(updated, "updated must not be null");
		Objects.requireNonNull(leaseOwner, "leaseOwner must not be null");
		int rows = tokenRepository.saveRefreshedToken(updated.ownerId(), updated.serviceId(), updated.keyId(),
				updated.accessTokenIv(), updated.accessTokenCt(), updated.refreshTokenIv(), updated.refreshTokenCt(),
				updated.tokenType(), updated.scopes(), updated.accessTokenExpiresAt(), updated.refreshTokenExpiresAt(),
				expectedVersion, leaseOwner);
		return rows == 1;
	}

	@Override
	@Transactional
	public boolean markReauthRequired(OwnerServiceKey key, String errorCode, long expectedVersion) {
		Objects.requireNonNull(key, "key must not be null");
		String boundedError = errorCode == null ? "reauth_required"
				: (errorCode.length() > 128 ? errorCode.substring(0, 128) : errorCode);
		return tokenRepository.markReauthRequired(key.ownerId(), key.serviceId(), boundedError, expectedVersion) == 1;
	}

	@Override
	@Transactional
	public void upsertInitialToken(OAuthTokenRecord record) {
		Objects.requireNonNull(record, "record must not be null");
		Instant now = clock.instant();
		Optional<OAuthTokenEntity> existing = tokenRepository.findForUpdate(record.ownerId(), record.serviceId());
		if (existing.isPresent()) {
			OAuthTokenEntity entity = existing.get();
			entity.overwriteWithInitialToken(record, now);
			tokenRepository.saveAndFlush(entity);
			return;
		}
		tokenRepository.saveAndFlush(OAuthTokenEntity.createInitial(record, now));
	}

	@Override
	public void insertPendingFlow(PendingFlowRecord record) {
		Objects.requireNonNull(record, "record must not be null");
		Instant now = clock.instant();
		cleanupExpiredPendingFlowsBestEffort(now);
		pendingFlowPersistence.insert(record, now);
	}

	private void cleanupExpiredPendingFlowsBestEffort(Instant now) {
		try {
			pendingFlowPersistence.cleanupExpiredBatch(now, EXPIRED_CLEANUP_BATCH_LIMIT);
		}
		catch (RuntimeException ignored) {
		}
	}

	@Override
	public Optional<PendingFlowRecord> consumeLaunchTicket(String launchTicketHash,
			Function<PendingFlowRecord, PendingFlowRecord> browserSessionBinder) {
		return pendingFlowPersistence.consumeLaunchTicket(launchTicketHash, clock.instant(), browserSessionBinder);
	}

	@Override
	public Optional<PendingFlowRecord> consumePendingState(String stateHash, String serviceId,
			String browserBindingHash) {
		return pendingFlowPersistence.consumePendingState(stateHash, serviceId, browserBindingHash, clock.instant());
	}

	@Override
	@Transactional(readOnly = true)
	public List<OAuthTokenRecord> findTokensNotUsingKey(String activeKeyId, String afterOwnerId, String afterServiceId,
			int limit) {
		Objects.requireNonNull(activeKeyId, "activeKeyId must not be null");
		if (limit <= 0) {
			throw new IllegalArgumentException("limit must be > 0");
		}
		String cursorOwner = afterOwnerId == null ? "" : afterOwnerId;
		String cursorService = afterServiceId == null ? "" : afterServiceId;
		return tokenRepository.findTokensNotUsingKey(activeKeyId, cursorOwner, cursorService, PageRequest.ofSize(limit))
			.stream()
			.map(OAuthTokenEntity::toRecord)
			.toList();
	}

	@Override
	@Transactional
	public boolean reencryptToken(OAuthTokenRecord updated, long expectedVersion, String expectedKeyId) {
		Objects.requireNonNull(updated, "updated must not be null");
		Objects.requireNonNull(expectedKeyId, "expectedKeyId must not be null");
		int rows = tokenRepository.reencryptToken(updated.ownerId(), updated.serviceId(), updated.keyId(),
				updated.accessTokenIv(), updated.accessTokenCt(), updated.refreshTokenIv(), updated.refreshTokenCt(),
				expectedVersion, expectedKeyId);
		return rows == 1;
	}

	@Override
	public boolean deletePendingStateIfPresent(String stateHash, String serviceId, String browserBindingHash) {
		return pendingFlowPersistence.deletePendingStateIfPresent(stateHash, serviceId, browserBindingHash);
	}

}
