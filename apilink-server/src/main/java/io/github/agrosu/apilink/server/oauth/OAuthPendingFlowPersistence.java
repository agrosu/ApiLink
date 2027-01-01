package io.github.agrosu.apilink.server.oauth;

import java.time.Instant;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.function.Function;

import io.github.agrosu.apilink.spi.OwnerServiceKey;
import io.github.agrosu.apilink.spi.PendingFlowRecord;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.data.domain.PageRequest;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Transactional;

@Repository
@ConditionalOnProperty(prefix = "apilink.oauth", name = "enabled", havingValue = "true")
public class OAuthPendingFlowPersistence {

	private final OAuthPendingFlowJpaRepository pendingFlowRepository;

	public OAuthPendingFlowPersistence(OAuthPendingFlowJpaRepository pendingFlowRepository) {
		this.pendingFlowRepository = Objects.requireNonNull(pendingFlowRepository,
				"pendingFlowRepository must not be null");
	}

	@Transactional
	public void insert(PendingFlowRecord record, Instant now) {
		pendingFlowRepository.saveAndFlush(OAuthPendingFlowEntity.createNew(record, now));
	}

	@Transactional
	public int cleanupExpiredBatch(Instant now, int limit) {
		List<OAuthPendingFlowEntity> expired = pendingFlowRepository.findExpiredForUpdateSkipLocked(now,
				PageRequest.ofSize(limit));
		if (expired.isEmpty()) {
			return 0;
		}
		pendingFlowRepository.deleteAllInBatch(expired);
		return expired.size();
	}

	@Transactional
	public Optional<PendingFlowRecord> consumeLaunchTicket(String launchTicketHash, Instant now,
			Function<PendingFlowRecord, PendingFlowRecord> browserSessionBinder) {
		Objects.requireNonNull(launchTicketHash, "launchTicketHash must not be null");
		Objects.requireNonNull(browserSessionBinder, "browserSessionBinder must not be null");

		int claimedRows = pendingFlowRepository.claimLaunchTicket(launchTicketHash, now);
		if (claimedRows != 1) {
			return Optional.empty();
		}

		OAuthPendingFlowEntity entity = pendingFlowRepository.findById(launchTicketHash).orElseThrow();
		PendingFlowRecord bound = browserSessionBinder.apply(entity.toRecord());
		entity.bindBrowserSession(bound);
		pendingFlowRepository.saveAndFlush(entity);
		return Optional.of(bound);
	}

	@Transactional
	public Optional<PendingFlowRecord> consumePendingState(String stateHash, String serviceId,
			String browserBindingHash, Instant now) {
		Objects.requireNonNull(stateHash, "stateHash must not be null");
		Objects.requireNonNull(serviceId, "serviceId must not be null");
		Objects.requireNonNull(browserBindingHash, "browserBindingHash must not be null");

		Optional<OAuthPendingFlowEntity> found = pendingFlowRepository.findConsumablePendingStateForUpdate(stateHash,
				serviceId, browserBindingHash, now);
		if (found.isEmpty()) {
			return Optional.empty();
		}

		OAuthPendingFlowEntity entity = found.get();
		PendingFlowRecord record = entity.toRecord();
		pendingFlowRepository.delete(entity);
		pendingFlowRepository.flush();
		return Optional.of(record);
	}

	@Transactional
	public boolean deletePendingStateIfPresent(String stateHash, String serviceId, String browserBindingHash) {
		if (stateHash == null || stateHash.isBlank() || serviceId == null || serviceId.isBlank()
				|| browserBindingHash == null || browserBindingHash.isBlank()) {
			return false;
		}
		return pendingFlowRepository.deletePendingStateIfPresent(stateHash, serviceId, browserBindingHash) > 0;
	}

	@Transactional
	public int deleteByKey(OwnerServiceKey key) {
		Objects.requireNonNull(key, "key must not be null");
		return pendingFlowRepository.deleteByOwnerAndService(key.ownerId(), key.serviceId());
	}

}
