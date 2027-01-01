package io.github.agrosu.apilink.server.oauth;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

import io.github.agrosu.apilink.spi.OAuthTokenRecord;
import io.github.agrosu.apilink.spi.OAuthTokenStatusRecord;
import io.github.agrosu.apilink.spi.TokenVault.RefreshPosition;
import jakarta.persistence.LockModeType;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

interface OAuthTokenJpaRepository extends JpaRepository<OAuthTokenEntity, OAuthTokenId> {

	String STATUS_SELECT = """
			SELECT new io.github.agrosu.apilink.spi.OAuthTokenStatusRecord(
			    t.id.ownerId, t.id.serviceId, t.status, t.keyId,
			    t.hasRefreshToken, t.tokenType, t.scopes,
			    t.accessTokenExpiresAt, t.refreshTokenExpiresAt,
			    t.lastErrorCode, t.version, t.updatedAt,
			    t.lastRefreshedAt, t.consecutiveRefreshFailures,
			    t.refreshLeaseOwner, t.refreshLeaseUntil
			)
			FROM OAuthTokenEntity t
			""";

	String ACTIVE_WITH_REFRESH_PREDICATE = """
			t.status = io.github.agrosu.apilink.spi.OAuthTokenRecord.Status.ACTIVE
			AND t.hasRefreshToken = true
			""";

	@Lock(LockModeType.PESSIMISTIC_WRITE)
	@Query("SELECT t FROM OAuthTokenEntity t WHERE t.id.ownerId = :ownerId AND t.id.serviceId = :serviceId")
	Optional<OAuthTokenEntity> findForUpdate(@Param("ownerId") String ownerId, @Param("serviceId") String serviceId);

	@Query(STATUS_SELECT + " WHERE t.id.ownerId = :ownerId ORDER BY t.id.serviceId ASC")
	List<OAuthTokenStatusRecord> findAllTokenStatusesByOwner(@Param("ownerId") String ownerId);

	@Query(STATUS_SELECT + " WHERE t.id.ownerId = :ownerId AND t.id.serviceId = :serviceId")
	Optional<OAuthTokenStatusRecord> findTokenStatus(@Param("ownerId") String ownerId,
			@Param("serviceId") String serviceId);

	@Query(STATUS_SELECT + " WHERE " + ACTIVE_WITH_REFRESH_PREDICATE
			+ " ORDER BY t.lastRefreshedAt ASC, t.id.ownerId ASC, t.id.serviceId ASC")
	List<OAuthTokenStatusRecord> findRefreshCandidates(Pageable pageable);

	@Query("""
			SELECT new io.github.agrosu.apilink.spi.TokenVault$RefreshPosition(
			    t.lastRefreshedAt, t.id.ownerId, t.id.serviceId
			)
			FROM OAuthTokenEntity t
			WHERE
			""" + ACTIVE_WITH_REFRESH_PREDICATE
			+ " ORDER BY t.lastRefreshedAt DESC, t.id.ownerId DESC, t.id.serviceId DESC")
	List<RefreshPosition> findRefreshScanEnd(Pageable pageable);

	@Query(STATUS_SELECT + " WHERE " + ACTIVE_WITH_REFRESH_PREDICATE + """
			AND (
			    t.lastRefreshedAt < :throughTime
			    OR (t.lastRefreshedAt = :throughTime AND (
			        t.id.ownerId < :throughOwner
			        OR (t.id.ownerId = :throughOwner AND t.id.serviceId <= :throughService)
			    ))
			)
			ORDER BY t.lastRefreshedAt ASC, t.id.ownerId ASC, t.id.serviceId ASC
			""")
	List<OAuthTokenStatusRecord> findRefreshCandidatesThrough(@Param("throughTime") Instant throughTime,
			@Param("throughOwner") String throughOwner, @Param("throughService") String throughService,
			Pageable pageable);

	@Query(STATUS_SELECT + " WHERE " + ACTIVE_WITH_REFRESH_PREDICATE + """
			AND (
			    t.lastRefreshedAt > :afterTime
			    OR (t.lastRefreshedAt = :afterTime AND (
			        t.id.ownerId > :afterOwner
			        OR (t.id.ownerId = :afterOwner AND t.id.serviceId > :afterService)
			    ))
			)
			AND (
			    t.lastRefreshedAt < :throughTime
			    OR (t.lastRefreshedAt = :throughTime AND (
			        t.id.ownerId < :throughOwner
			        OR (t.id.ownerId = :throughOwner AND t.id.serviceId <= :throughService)
			    ))
			)
			ORDER BY t.lastRefreshedAt ASC, t.id.ownerId ASC, t.id.serviceId ASC
			""")
	List<OAuthTokenStatusRecord> findRefreshCandidatesBetween(@Param("afterTime") Instant afterTime,
			@Param("afterOwner") String afterOwner, @Param("afterService") String afterService,
			@Param("throughTime") Instant throughTime, @Param("throughOwner") String throughOwner,
			@Param("throughService") String throughService, Pageable pageable);

	@Modifying(clearAutomatically = true, flushAutomatically = true)
	@Query("""
			UPDATE OAuthTokenEntity t
			SET t.refreshLeaseOwner = :leaseOwner,
			    t.refreshLeaseUntil = TIMESTAMPADD(SECOND, :leaseSeconds, INSTANT)
			WHERE t.id.ownerId = :ownerId
			  AND t.id.serviceId = :serviceId
			  AND t.status = io.github.agrosu.apilink.spi.OAuthTokenRecord.Status.ACTIVE
			  AND t.version = :expectedVersion
			  AND (t.refreshLeaseOwner IS NULL OR t.refreshLeaseUntil <= INSTANT)
			""")
	int claimRefreshLeaseIgnoringBackoff(@Param("ownerId") String ownerId, @Param("serviceId") String serviceId,
			@Param("expectedVersion") long expectedVersion, @Param("leaseOwner") String leaseOwner,
			@Param("leaseSeconds") int leaseSeconds);

	@Modifying(clearAutomatically = true, flushAutomatically = true)
	@Query("""
			UPDATE OAuthTokenEntity t
			SET t.refreshLeaseOwner = :leaseOwner,
			    t.refreshLeaseUntil = TIMESTAMPADD(SECOND, :leaseSeconds, INSTANT)
			WHERE t.id.ownerId = :ownerId
			  AND t.id.serviceId = :serviceId
			  AND t.status = io.github.agrosu.apilink.spi.OAuthTokenRecord.Status.ACTIVE
			  AND t.version = :expectedVersion
			  AND (t.refreshLeaseOwner IS NULL OR t.refreshLeaseUntil <= INSTANT)
			  AND (t.refreshLeaseUntil IS NULL OR t.refreshLeaseUntil <= INSTANT)
			""")
	int claimRefreshLeaseHonoringBackoff(@Param("ownerId") String ownerId, @Param("serviceId") String serviceId,
			@Param("expectedVersion") long expectedVersion, @Param("leaseOwner") String leaseOwner,
			@Param("leaseSeconds") int leaseSeconds);

	@Modifying(clearAutomatically = true, flushAutomatically = true)
	@Query("""
			UPDATE OAuthTokenEntity t
			SET t.refreshLeaseOwner = NULL,
			    t.refreshLeaseUntil = NULL,
			    t.consecutiveRefreshFailures = t.consecutiveRefreshFailures + :failureIncrement,
			    t.lastErrorCode = COALESCE(:errorCode, t.lastErrorCode)
			WHERE t.id.ownerId = :ownerId
			  AND t.id.serviceId = :serviceId
			  AND t.refreshLeaseOwner = :leaseOwner
			""")
	int releaseRefreshLeaseWithoutBackoff(@Param("ownerId") String ownerId, @Param("serviceId") String serviceId,
			@Param("leaseOwner") String leaseOwner, @Param("failureIncrement") int failureIncrement,
			@Param("errorCode") String errorCode);

	@Modifying(clearAutomatically = true, flushAutomatically = true)
	@Query("""
			UPDATE OAuthTokenEntity t
			SET t.refreshLeaseOwner = NULL,
			    t.refreshLeaseUntil = TIMESTAMPADD(SECOND, :backoffSeconds, INSTANT),
			    t.consecutiveRefreshFailures = t.consecutiveRefreshFailures + :failureIncrement,
			    t.lastErrorCode = COALESCE(:errorCode, t.lastErrorCode)
			WHERE t.id.ownerId = :ownerId
			  AND t.id.serviceId = :serviceId
			  AND t.refreshLeaseOwner = :leaseOwner
			""")
	int releaseRefreshLeaseWithBackoff(@Param("ownerId") String ownerId, @Param("serviceId") String serviceId,
			@Param("leaseOwner") String leaseOwner, @Param("failureIncrement") int failureIncrement,
			@Param("errorCode") String errorCode, @Param("backoffSeconds") int backoffSeconds);

	@Modifying(clearAutomatically = true, flushAutomatically = true)
	@Query("DELETE FROM OAuthTokenEntity t WHERE t.id.ownerId = :ownerId AND t.id.serviceId = :serviceId")
	int deleteByOwnerAndService(@Param("ownerId") String ownerId, @Param("serviceId") String serviceId);

	@Modifying(clearAutomatically = true, flushAutomatically = true)
	@Query("""
			UPDATE OAuthTokenEntity t
			SET t.status = io.github.agrosu.apilink.spi.OAuthTokenRecord.Status.ACTIVE,
			    t.keyId = :keyId,
			    t.accessTokenIv = :accessTokenIv,
			    t.accessTokenCt = :accessTokenCt,
			    t.refreshTokenIv = :refreshTokenIv,
			    t.refreshTokenCt = :refreshTokenCt,
			    t.tokenType = :tokenType,
			    t.scopes = :scopes,
			    t.accessTokenExpiresAt = :accessTokenExpiresAt,
			    t.refreshTokenExpiresAt = :refreshTokenExpiresAt,
			    t.lastErrorCode = NULL,
			    t.lastRefreshedAt = INSTANT,
			    t.consecutiveRefreshFailures = 0,
			    t.refreshLeaseOwner = NULL,
			    t.refreshLeaseUntil = NULL,
			    t.version = t.version + 1,
			    t.updatedAt = INSTANT
			WHERE t.id.ownerId = :ownerId
			  AND t.id.serviceId = :serviceId
			  AND t.version = :expectedVersion
			  AND t.refreshLeaseOwner = :leaseOwner
			""")
	int saveRefreshedToken(@Param("ownerId") String ownerId, @Param("serviceId") String serviceId,
			@Param("keyId") String keyId, @Param("accessTokenIv") byte[] accessTokenIv,
			@Param("accessTokenCt") byte[] accessTokenCt, @Param("refreshTokenIv") byte[] refreshTokenIv,
			@Param("refreshTokenCt") byte[] refreshTokenCt, @Param("tokenType") String tokenType,
			@Param("scopes") String scopes, @Param("accessTokenExpiresAt") Instant accessTokenExpiresAt,
			@Param("refreshTokenExpiresAt") Instant refreshTokenExpiresAt,
			@Param("expectedVersion") long expectedVersion, @Param("leaseOwner") String leaseOwner);

	@Modifying(clearAutomatically = true, flushAutomatically = true)
	@Query("""
			UPDATE OAuthTokenEntity t
			SET t.status = io.github.agrosu.apilink.spi.OAuthTokenRecord.Status.REAUTH_REQUIRED,
			    t.lastErrorCode = :errorCode,
			    t.refreshLeaseOwner = NULL,
			    t.refreshLeaseUntil = NULL,
			    t.version = t.version + 1,
			    t.updatedAt = INSTANT
			WHERE t.id.ownerId = :ownerId
			  AND t.id.serviceId = :serviceId
			  AND t.version = :expectedVersion
			""")
	int markReauthRequired(@Param("ownerId") String ownerId, @Param("serviceId") String serviceId,
			@Param("errorCode") String errorCode, @Param("expectedVersion") long expectedVersion);

	@Query("""
			SELECT t
			FROM OAuthTokenEntity t
			WHERE t.keyId <> :activeKeyId
			  AND (t.id.ownerId > :afterOwnerId OR (t.id.ownerId = :afterOwnerId AND t.id.serviceId > :afterServiceId))
			ORDER BY t.id.ownerId ASC, t.id.serviceId ASC
			""")
	List<OAuthTokenEntity> findTokensNotUsingKey(@Param("activeKeyId") String activeKeyId,
			@Param("afterOwnerId") String afterOwnerId, @Param("afterServiceId") String afterServiceId,
			Pageable pageable);

	@Modifying(clearAutomatically = true, flushAutomatically = true)
	@Query("""
			UPDATE OAuthTokenEntity t
			SET t.keyId = :keyId,
			    t.accessTokenIv = :accessTokenIv,
			    t.accessTokenCt = :accessTokenCt,
			    t.refreshTokenIv = :refreshTokenIv,
			    t.refreshTokenCt = :refreshTokenCt,
			    t.updatedAt = INSTANT
			WHERE t.id.ownerId = :ownerId
			  AND t.id.serviceId = :serviceId
			  AND t.version = :expectedVersion
			  AND t.keyId = :expectedKeyId
			""")
	int reencryptToken(@Param("ownerId") String ownerId, @Param("serviceId") String serviceId,
			@Param("keyId") String keyId, @Param("accessTokenIv") byte[] accessTokenIv,
			@Param("accessTokenCt") byte[] accessTokenCt, @Param("refreshTokenIv") byte[] refreshTokenIv,
			@Param("refreshTokenCt") byte[] refreshTokenCt, @Param("expectedVersion") long expectedVersion,
			@Param("expectedKeyId") String expectedKeyId);

}
