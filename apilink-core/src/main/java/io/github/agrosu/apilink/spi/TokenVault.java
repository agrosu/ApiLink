package io.github.agrosu.apilink.spi;

import java.util.List;
import java.util.Optional;
import java.util.function.Function;

/**
 * DB-agnostic persistence SPI for vaulted OAuth 2.0 tokens and browser-bound PKCE pending
 * flows.
 *
 * <p>
 * Implementations backed by any database (PostgreSQL, MySQL, Oracle, SQL Server, document
 * stores, etc.) MUST honor the following concurrency, clock, and security invariants:
 * <ul>
 * <li><strong>Authoritative store clock for leases:</strong>
 * {@link #tryClaimRefreshLease} and {@link #releaseRefreshLease} must evaluate lease
 * expiration and backoff timestamps against the backing store's authoritative clock
 * rather than individual JVM wall clocks so multi-instance clock skew cannot cause
 * concurrent spends of a rotating refresh token.</li>
 * <li><strong>Owner-only CAS on refresh commit:</strong> {@link #saveRefreshedToken} must
 * match
 * {@code (ownerId, serviceId, version == expectedVersion, refreshLeaseOwner == leaseOwner)}
 * <em>without</em> rejecting rows whose lease timestamp has elapsed, so a slow provider
 * refresh still persists a rotated refresh token if no peer claimed the lease.</li>
 * <li><strong>Short transaction boundaries:</strong> Implementations must never hold
 * database connections open across outbound HTTP calls.</li>
 * <li><strong>Atomic single-use flow consumption:</strong> {@link #consumeLaunchTicket}
 * and {@link #consumePendingState} must consume each ticket/state atomically so replays
 * fail closed.</li>
 * </ul>
 */
public interface TokenVault {

	record DeleteResult(int tokensDeleted, int pendingFlowsDeleted) {
	}

	Optional<OAuthTokenRecord> findToken(OwnerServiceKey key);

	List<OAuthTokenStatusRecord> findAllTokenStatusesByOwner(String ownerId);

	Optional<OAuthTokenStatusRecord> findTokenStatus(OwnerServiceKey key);

	/**
	 * Returns a ciphertext-free list of {@code ACTIVE} token rows that hold a refresh
	 * token, ordered oldest {@code lastRefreshedAt} first, for background refresh
	 * selection.
	 */
	List<OAuthTokenStatusRecord> findRefreshCandidates();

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
