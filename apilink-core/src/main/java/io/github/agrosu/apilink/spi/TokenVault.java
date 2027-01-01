package io.github.agrosu.apilink.spi;

import java.time.Instant;
import java.util.Comparator;
import java.util.List;
import java.util.Optional;
import java.util.function.Function;

public interface TokenVault {

	record DeleteResult(int tokensDeleted, int pendingFlowsDeleted) {
	}

	Optional<OAuthTokenRecord> findToken(OwnerServiceKey key);

	List<OAuthTokenStatusRecord> findAllTokenStatusesByOwner(String ownerId);

	Optional<OAuthTokenStatusRecord> findTokenStatus(OwnerServiceKey key);

	List<OAuthTokenStatusRecord> findRefreshCandidates();

	default Optional<RefreshPosition> findRefreshScanEnd() {
		return findRefreshCandidates().stream().map(RefreshPosition::from).max(RefreshPosition.ORDER);
	}

	default List<OAuthTokenStatusRecord> findRefreshCandidates(RefreshPosition after, RefreshPosition through,
			int limit) {
		return findRefreshCandidates().stream()
			.filter(row -> RefreshPosition.from(row).isInScan(after, through))
			.sorted(Comparator.comparing(RefreshPosition::from, RefreshPosition.ORDER))
			.limit(limit)
			.toList();
	}

	record RefreshPosition(Instant lastRefreshedAt, String ownerId, String serviceId) {

		private static final Comparator<RefreshPosition> ORDER = Comparator
			.comparing(RefreshPosition::lastRefreshedAt, Comparator.nullsFirst(Comparator.naturalOrder()))
			.thenComparing(RefreshPosition::ownerId)
			.thenComparing(RefreshPosition::serviceId);

		public static RefreshPosition from(OAuthTokenStatusRecord row) {
			return new RefreshPosition(row.lastRefreshedAt(), row.ownerId(), row.serviceId());
		}

		private boolean isInScan(RefreshPosition after, RefreshPosition through) {
			return (after == null || ORDER.compare(this, after) > 0) && ORDER.compare(this, through) <= 0;
		}

	}

	boolean tryClaimRefreshLease(OwnerServiceKey key, long expectedVersion, String leaseOwner, long leaseSeconds,
			boolean honorBackoff);

	boolean releaseRefreshLease(OwnerServiceKey key, String leaseOwner, String errorCode, long backoffSeconds);

	DeleteResult deleteTokenAndPendingFlows(OwnerServiceKey key);

	boolean saveRefreshedToken(OAuthTokenRecord updated, long expectedVersion, String leaseOwner);

	boolean markReauthRequired(OwnerServiceKey key, String errorCode, long expectedVersion);

	void upsertInitialToken(OAuthTokenRecord record);

	void insertPendingFlow(PendingFlowRecord record);

	Optional<PendingFlowRecord> consumeLaunchTicket(String launchTicketHash,
			Function<PendingFlowRecord, PendingFlowRecord> browserSessionBinder);

	Optional<PendingFlowRecord> consumePendingState(String stateHash, String serviceId, String browserBindingHash);

	default List<OAuthTokenRecord> findTokensNotUsingKey(String activeKeyId, int limit) {
		return findTokensNotUsingKey(activeKeyId, "", "", limit);
	}

	List<OAuthTokenRecord> findTokensNotUsingKey(String activeKeyId, String afterOwnerId, String afterServiceId,
			int limit);

	boolean reencryptToken(OAuthTokenRecord updated, long expectedVersion, String expectedKeyId);

	boolean deletePendingStateIfPresent(String stateHash, String serviceId, String browserBindingHash);

}
