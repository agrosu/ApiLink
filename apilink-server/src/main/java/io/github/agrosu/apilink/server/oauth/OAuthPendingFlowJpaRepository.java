package io.github.agrosu.apilink.server.oauth;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

import jakarta.persistence.LockModeType;
import jakarta.persistence.QueryHint;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.jpa.repository.QueryHints;
import org.springframework.data.repository.query.Param;

interface OAuthPendingFlowJpaRepository extends JpaRepository<OAuthPendingFlowEntity, String> {

	@Lock(LockModeType.PESSIMISTIC_WRITE)
	@QueryHints(@QueryHint(name = "jakarta.persistence.lock.timeout", value = "-2"))
	@Query("SELECT f FROM OAuthPendingFlowEntity f WHERE f.expiresAt <= :now")
	List<OAuthPendingFlowEntity> findExpiredForUpdateSkipLocked(@Param("now") Instant now, Pageable pageable);

	@Modifying(clearAutomatically = true, flushAutomatically = true)
	@Query("""
			UPDATE OAuthPendingFlowEntity f
			SET f.launchConsumedAt = :now
			WHERE f.launchTicketHash = :launchTicketHash
			  AND f.launchConsumedAt IS NULL
			  AND f.expiresAt > :now
			""")
	int claimLaunchTicket(@Param("launchTicketHash") String launchTicketHash, @Param("now") Instant now);

	@Lock(LockModeType.PESSIMISTIC_WRITE)
	@Query("""
			SELECT f
			FROM OAuthPendingFlowEntity f
			WHERE f.stateHash = :stateHash
			  AND f.serviceId = :serviceId
			  AND f.browserBindingHash = :browserBindingHash
			  AND f.launchConsumedAt IS NOT NULL
			  AND f.expiresAt > :now
			""")
	Optional<OAuthPendingFlowEntity> findConsumablePendingStateForUpdate(@Param("stateHash") String stateHash,
			@Param("serviceId") String serviceId, @Param("browserBindingHash") String browserBindingHash,
			@Param("now") Instant now);

	@Modifying(clearAutomatically = true, flushAutomatically = true)
	@Query("""
			DELETE FROM OAuthPendingFlowEntity f
			WHERE f.stateHash = :stateHash
			  AND f.serviceId = :serviceId
			  AND f.browserBindingHash = :browserBindingHash
			""")
	int deletePendingStateIfPresent(@Param("stateHash") String stateHash, @Param("serviceId") String serviceId,
			@Param("browserBindingHash") String browserBindingHash);

	@Modifying(clearAutomatically = true, flushAutomatically = true)
	@Query("DELETE FROM OAuthPendingFlowEntity f WHERE f.ownerId = :ownerId AND f.serviceId = :serviceId")
	int deleteByOwnerAndService(@Param("ownerId") String ownerId, @Param("serviceId") String serviceId);

}
