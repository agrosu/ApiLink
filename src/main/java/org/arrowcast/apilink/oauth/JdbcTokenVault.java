package org.arrowcast.apilink.oauth;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Clock;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.function.Function;

import org.arrowcast.apilink.spi.OwnerServiceKey;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * Conditional PostgreSQL repository managing {@code oauth_tokens} and
 * {@code oauth_pending_flows} via short, explicit {@link TransactionTemplate}
 * boundaries so database connections are never held across outbound HTTP calls.
 */
@Repository
@ConditionalOnProperty(prefix = "apilink.oauth", name = "enabled", havingValue = "true")
public class JdbcTokenVault {

    private static final int EXPIRED_CLEANUP_BATCH_LIMIT = 100;

    private final JdbcClient jdbcClient;
    private final TransactionTemplate transactionTemplate;
    private final Clock clock;

    @Autowired
    public JdbcTokenVault(JdbcClient jdbcClient, PlatformTransactionManager transactionManager) {
        this(jdbcClient, transactionManager, Clock.systemUTC());
    }

    JdbcTokenVault(JdbcClient jdbcClient, PlatformTransactionManager transactionManager, Clock clock) {
        this.jdbcClient = Objects.requireNonNull(jdbcClient, "jdbcClient must not be null");
        this.transactionTemplate = new TransactionTemplate(
                Objects.requireNonNull(transactionManager, "transactionManager must not be null"));
        this.clock = Objects.requireNonNull(clock, "clock must not be null");
    }

    public Optional<OAuthTokenRecord> findToken(OwnerServiceKey key) {
        Objects.requireNonNull(key, "key must not be null");
        return jdbcClient.sql("""
                SELECT owner_id, service_id, status, key_id,
                       access_token_iv, access_token_ct,
                       refresh_token_iv, refresh_token_ct,
                       token_type, scopes,
                       access_token_expires_at, refresh_token_expires_at,
                       last_error_code, version, updated_at
                FROM oauth_tokens
                WHERE owner_id = :ownerId AND service_id = :serviceId
                """)
                .param("ownerId", key.ownerId())
                .param("serviceId", key.serviceId())
                .query(JdbcTokenVault::mapTokenRecord)
                .optional();
    }

    private static final String STATUS_COLUMNS = """
            owner_id, service_id, status, key_id,
            (refresh_token_iv IS NOT NULL AND octet_length(refresh_token_iv) > 0
             AND refresh_token_ct IS NOT NULL AND octet_length(refresh_token_ct) > 0) AS has_refresh_token,
            token_type, scopes,
            access_token_expires_at, refresh_token_expires_at,
            last_error_code, version, updated_at,
            last_refreshed_at, consecutive_refresh_failures,
            refresh_lease_owner, refresh_lease_until
            """;
    private static final int REFRESH_CANDIDATE_LIMIT = 500;

    public List<OAuthTokenStatusRecord> findAllTokenStatusesByOwner(String ownerId) {
        Objects.requireNonNull(ownerId, "ownerId must not be null");
        return jdbcClient.sql("SELECT " + STATUS_COLUMNS + """
                FROM oauth_tokens
                WHERE owner_id = :ownerId
                ORDER BY service_id
                """)
                .param("ownerId", ownerId)
                .query(JdbcTokenVault::mapTokenStatusRecord)
                .list();
    }

    public Optional<OAuthTokenStatusRecord> findTokenStatus(OwnerServiceKey key) {
        Objects.requireNonNull(key, "key must not be null");
        return jdbcClient.sql("SELECT " + STATUS_COLUMNS + """
                FROM oauth_tokens
                WHERE owner_id = :ownerId AND service_id = :serviceId
                """)
                .param("ownerId", key.ownerId())
                .param("serviceId", key.serviceId())
                .query(JdbcTokenVault::mapTokenStatusRecord)
                .optional();
    }

    /**
     * Ciphertext-free list of {@code ACTIVE} rows that hold a refresh token, oldest
     * {@code last_refreshed_at} first, for the background refresher's due-selection.
     */
    public List<OAuthTokenStatusRecord> findRefreshCandidates() {
        return jdbcClient.sql("SELECT " + STATUS_COLUMNS + """
                FROM oauth_tokens
                WHERE status = 'ACTIVE'
                  AND refresh_token_iv IS NOT NULL AND octet_length(refresh_token_iv) > 0
                  AND refresh_token_ct IS NOT NULL AND octet_length(refresh_token_ct) > 0
                ORDER BY last_refreshed_at
                LIMIT :limit
                """)
                .param("limit", REFRESH_CANDIDATE_LIMIT)
                .query(JdbcTokenVault::mapTokenStatusRecord)
                .list();
    }

    /**
     * Atomically claims the refresh lease for one row using PostgreSQL {@code now()} (never the
     * app clock). A lease is active while {@code refresh_lease_owner} is set and
     * {@code refresh_lease_until} is in the future. When {@code refresh_lease_owner} is null and
     * {@code refresh_lease_until} is in the future the row is in backoff, which only the
     * background path ({@code honorBackoff = true}) respects.
     *
     * @return {@code true} when exactly one row was claimed
     */
    public boolean tryClaimRefreshLease(
            OwnerServiceKey key,
            long expectedVersion,
            String leaseOwner,
            long leaseSeconds,
            boolean honorBackoff
    ) {
        Objects.requireNonNull(key, "key must not be null");
        Objects.requireNonNull(leaseOwner, "leaseOwner must not be null");
        String backoffClause = honorBackoff
                ? " AND (refresh_lease_until IS NULL OR refresh_lease_until <= now())"
                : "";
        return Boolean.TRUE.equals(transactionTemplate.execute(status -> {
            int rows = jdbcClient.sql("""
                    UPDATE oauth_tokens
                    SET refresh_lease_owner = :leaseOwner,
                        refresh_lease_until = now() + (:leaseSeconds * interval '1 second')
                    WHERE owner_id = :ownerId
                      AND service_id = :serviceId
                      AND status = 'ACTIVE'
                      AND version = :expectedVersion
                      AND (refresh_lease_owner IS NULL OR refresh_lease_until <= now())
                    """ + backoffClause)
                    .param("leaseOwner", leaseOwner)
                    .param("leaseSeconds", leaseSeconds)
                    .param("ownerId", key.ownerId())
                    .param("serviceId", key.serviceId())
                    .param("expectedVersion", expectedVersion)
                    .update();
            return rows == 1;
        }));
    }

    /**
     * Releases a lease held by {@code leaseOwner}. With a non-null {@code errorCode} this records a
     * failed attempt: increments {@code consecutive_refresh_failures}, stores the code, and (when
     * {@code backoffSeconds > 0}) leaves {@code refresh_lease_until} in the future with a null owner
     * so the background path waits. Does not change {@code version}.
     */
    public boolean releaseRefreshLease(
            OwnerServiceKey key,
            String leaseOwner,
            String errorCode,
            long backoffSeconds
    ) {
        Objects.requireNonNull(key, "key must not be null");
        Objects.requireNonNull(leaseOwner, "leaseOwner must not be null");
        boolean failure = errorCode != null;
        String boundedError = !failure ? null : (errorCode.length() > 128 ? errorCode.substring(0, 128) : errorCode);
        long backoff = failure ? Math.max(0L, backoffSeconds) : 0L;
        return Boolean.TRUE.equals(transactionTemplate.execute(status -> {
            int rows = jdbcClient.sql("""
                    UPDATE oauth_tokens
                    SET refresh_lease_owner = NULL,
                        refresh_lease_until = CASE WHEN :backoff > 0
                            THEN now() + (:backoff * interval '1 second') ELSE NULL END,
                        consecutive_refresh_failures = consecutive_refresh_failures + :failureIncrement,
                        last_error_code = COALESCE(:errorCode, last_error_code)
                    WHERE owner_id = :ownerId
                      AND service_id = :serviceId
                      AND refresh_lease_owner = :leaseOwner
                    """)
                    .param("backoff", backoff)
                    .param("failureIncrement", failure ? 1 : 0)
                    .param("errorCode", boundedError)
                    .param("ownerId", key.ownerId())
                    .param("serviceId", key.serviceId())
                    .param("leaseOwner", leaseOwner)
                    .update();
            return rows == 1;
        }));
    }

    public DeleteResult deleteTokenAndPendingFlows(OwnerServiceKey key) {
        Objects.requireNonNull(key, "key must not be null");
        DeleteResult result = transactionTemplate.execute(status -> {
            int tokensDeleted = jdbcClient.sql("""
                    DELETE FROM oauth_tokens
                    WHERE owner_id = :ownerId AND service_id = :serviceId
                    """)
                    .param("ownerId", key.ownerId())
                    .param("serviceId", key.serviceId())
                    .update();
            int pendingFlowsDeleted = jdbcClient.sql("""
                    DELETE FROM oauth_pending_flows
                    WHERE owner_id = :ownerId AND service_id = :serviceId
                    """)
                    .param("ownerId", key.ownerId())
                    .param("serviceId", key.serviceId())
                    .update();
            return new DeleteResult(tokensDeleted, pendingFlowsDeleted);
        });
        return result == null ? new DeleteResult(0, 0) : result;
    }

    /**
     * Compare-and-swap commit of a refreshed token. Requires both the expected {@code version} and
     * that {@code leaseOwner} still owns the lease (owner, not lease time: an expired lease that no
     * peer claimed must still commit so a provider-rotated refresh token is never dropped).
     */
    public boolean saveRefreshedToken(OAuthTokenRecord updated, long expectedVersion, String leaseOwner) {
        Objects.requireNonNull(updated, "updated must not be null");
        Objects.requireNonNull(leaseOwner, "leaseOwner must not be null");
        return Boolean.TRUE.equals(transactionTemplate.execute(status -> {
            int rows = jdbcClient.sql("""
                    UPDATE oauth_tokens
                    SET status = :status,
                        key_id = :keyId,
                        access_token_iv = :accessTokenIv,
                        access_token_ct = :accessTokenCt,
                        refresh_token_iv = :refreshTokenIv,
                        refresh_token_ct = :refreshTokenCt,
                        token_type = :tokenType,
                        scopes = :scopes,
                        access_token_expires_at = :accessTokenExpiresAt,
                        refresh_token_expires_at = :refreshTokenExpiresAt,
                        last_error_code = NULL,
                        last_refreshed_at = now(),
                        consecutive_refresh_failures = 0,
                        refresh_lease_owner = NULL,
                        refresh_lease_until = NULL,
                        version = version + 1,
                        updated_at = now()
                    WHERE owner_id = :ownerId
                      AND service_id = :serviceId
                      AND version = :expectedVersion
                      AND refresh_lease_owner = :leaseOwner
                    """)
                    .param("status", OAuthTokenRecord.Status.ACTIVE.name())
                    .param("keyId", updated.keyId())
                    .param("accessTokenIv", updated.accessTokenIv())
                    .param("accessTokenCt", updated.accessTokenCt())
                    .param("refreshTokenIv", updated.refreshTokenIv())
                    .param("refreshTokenCt", updated.refreshTokenCt())
                    .param("tokenType", updated.tokenType())
                    .param("scopes", updated.scopes())
                    .param("accessTokenExpiresAt", toTimestamp(updated.accessTokenExpiresAt()))
                    .param("refreshTokenExpiresAt", toTimestamp(updated.refreshTokenExpiresAt()))
                    .param("ownerId", updated.ownerId())
                    .param("serviceId", updated.serviceId())
                    .param("expectedVersion", expectedVersion)
                    .param("leaseOwner", leaseOwner)
                    .update();
            return rows == 1;
        }));
    }

    public boolean markReauthRequired(OwnerServiceKey key, String errorCode, long expectedVersion) {
        Objects.requireNonNull(key, "key must not be null");
        String boundedError = errorCode == null ? "reauth_required"
                : (errorCode.length() > 128 ? errorCode.substring(0, 128) : errorCode);
        return Boolean.TRUE.equals(transactionTemplate.execute(status -> {
            int rows = jdbcClient.sql("""
                    UPDATE oauth_tokens
                    SET status = :status,
                        last_error_code = :errorCode,
                        refresh_lease_owner = NULL,
                        refresh_lease_until = NULL,
                        version = version + 1,
                        updated_at = now()
                    WHERE owner_id = :ownerId
                      AND service_id = :serviceId
                      AND version = :expectedVersion
                    """)
                    .param("status", OAuthTokenRecord.Status.REAUTH_REQUIRED.name())
                    .param("errorCode", boundedError)
                    .param("ownerId", key.ownerId())
                    .param("serviceId", key.serviceId())
                    .param("expectedVersion", expectedVersion)
                    .update();
            return rows == 1;
        }));
    }

    public void upsertInitialToken(OAuthTokenRecord record) {
        Objects.requireNonNull(record, "record must not be null");
        transactionTemplate.executeWithoutResult(status -> jdbcClient.sql("""
                INSERT INTO oauth_tokens (
                    owner_id, service_id, status, key_id,
                    access_token_iv, access_token_ct,
                    refresh_token_iv, refresh_token_ct,
                    token_type, scopes,
                    access_token_expires_at, refresh_token_expires_at,
                    last_error_code, version, updated_at,
                    last_refreshed_at, consecutive_refresh_failures,
                    refresh_lease_owner, refresh_lease_until
                ) VALUES (
                    :ownerId, :serviceId, :status, :keyId,
                    :accessTokenIv, :accessTokenCt,
                    :refreshTokenIv, :refreshTokenCt,
                    :tokenType, :scopes,
                    :accessTokenExpiresAt, :refreshTokenExpiresAt,
                    NULL, 0, now(),
                    now(), 0, NULL, NULL
                )
                ON CONFLICT (owner_id, service_id) DO UPDATE SET
                    status = EXCLUDED.status,
                    key_id = EXCLUDED.key_id,
                    access_token_iv = EXCLUDED.access_token_iv,
                    access_token_ct = EXCLUDED.access_token_ct,
                    refresh_token_iv = EXCLUDED.refresh_token_iv,
                    refresh_token_ct = EXCLUDED.refresh_token_ct,
                    token_type = EXCLUDED.token_type,
                    scopes = EXCLUDED.scopes,
                    access_token_expires_at = EXCLUDED.access_token_expires_at,
                    refresh_token_expires_at = EXCLUDED.refresh_token_expires_at,
                    last_error_code = NULL,
                    last_refreshed_at = now(),
                    consecutive_refresh_failures = 0,
                    refresh_lease_owner = NULL,
                    refresh_lease_until = NULL,
                    version = oauth_tokens.version + 1,
                    updated_at = now()
                """)
                .param("ownerId", record.ownerId())
                .param("serviceId", record.serviceId())
                .param("status", OAuthTokenRecord.Status.ACTIVE.name())
                .param("keyId", record.keyId())
                .param("accessTokenIv", record.accessTokenIv())
                .param("accessTokenCt", record.accessTokenCt())
                .param("refreshTokenIv", record.refreshTokenIv())
                .param("refreshTokenCt", record.refreshTokenCt())
                .param("tokenType", record.tokenType())
                .param("scopes", record.scopes())
                .param("accessTokenExpiresAt", toTimestamp(record.accessTokenExpiresAt()))
                .param("refreshTokenExpiresAt", toTimestamp(record.refreshTokenExpiresAt()))
                .update());
    }

    public void insertPendingFlow(PendingFlowRecord record) {
        Objects.requireNonNull(record, "record must not be null");
        Timestamp now = toTimestamp(clock.instant());
        cleanupExpiredPendingFlowsBestEffort(now);
        transactionTemplate.executeWithoutResult(status -> jdbcClient.sql("""
                INSERT INTO oauth_pending_flows (
                    state_hash, launch_ticket_hash, owner_id, service_id, key_id,
                    pkce_verifier_iv, pkce_verifier_ct, browser_binding_hash,
                    launch_consumed_at, expires_at, created_at
                ) VALUES (
                    :stateHash, :launchTicketHash, :ownerId, :serviceId, :keyId,
                    :pkceVerifierIv, :pkceVerifierCt, :browserBindingHash,
                    NULL, :expiresAt, :createdAt
                )
                """)
                .param("stateHash", record.stateHash())
                .param("launchTicketHash", record.launchTicketHash())
                .param("ownerId", record.ownerId())
                .param("serviceId", record.serviceId())
                .param("keyId", record.keyId())
                .param("pkceVerifierIv", record.pkceVerifierIv())
                .param("pkceVerifierCt", record.pkceVerifierCt())
                .param("browserBindingHash", record.browserBindingHash())
                .param("expiresAt", toTimestamp(record.expiresAt()))
                .param("createdAt", record.createdAt() != null ? toTimestamp(record.createdAt()) : now)
                .update());
    }

    private void cleanupExpiredPendingFlowsBestEffort(Timestamp now) {
        try {
            transactionTemplate.executeWithoutResult(status -> jdbcClient.sql("""
                    DELETE FROM oauth_pending_flows
                    WHERE launch_ticket_hash IN (
                        SELECT launch_ticket_hash
                        FROM oauth_pending_flows
                        WHERE expires_at <= :now
                        FOR UPDATE SKIP LOCKED
                        LIMIT :limit
                    )
                    """)
                    .param("now", now)
                    .param("limit", EXPIRED_CLEANUP_BATCH_LIMIT)
                    .update());
        } catch (RuntimeException ignored) {
            // Best-effort bounded cleanup must never fail or deadlock new flow insertion
        }
    }

    /**
     * Atomically marks a one-time launch ticket as consumed and binds the browser-session
     * {@code state_hash}, {@code browser_binding_hash}, and optional encrypted PKCE verifier
     * inside a single short PostgreSQL transaction.
     */
    public Optional<PendingFlowRecord> consumeLaunchTicket(
            String launchTicketHash,
            Function<PendingFlowRecord, PendingFlowRecord> browserSessionBinder
    ) {
        Objects.requireNonNull(launchTicketHash, "launchTicketHash must not be null");
        Objects.requireNonNull(browserSessionBinder, "browserSessionBinder must not be null");

        Timestamp now = toTimestamp(clock.instant());
        return transactionTemplate.execute(status -> {
            Optional<PendingFlowRecord> claimed = jdbcClient.sql("""
                    UPDATE oauth_pending_flows
                    SET launch_consumed_at = :now
                    WHERE launch_ticket_hash = :launchTicketHash
                      AND launch_consumed_at IS NULL
                      AND expires_at > :now
                    RETURNING state_hash, launch_ticket_hash, owner_id, service_id, key_id,
                              pkce_verifier_iv, pkce_verifier_ct, browser_binding_hash,
                              launch_consumed_at, expires_at, created_at
                    """)
                    .param("now", now)
                    .param("launchTicketHash", launchTicketHash)
                    .query(JdbcTokenVault::mapPendingFlowRecord)
                    .optional();

            if (claimed.isEmpty()) {
                return Optional.empty();
            }

            PendingFlowRecord bound = browserSessionBinder.apply(claimed.get());
            jdbcClient.sql("""
                    UPDATE oauth_pending_flows
                    SET state_hash = :stateHash,
                        key_id = :keyId,
                        pkce_verifier_iv = :pkceVerifierIv,
                        pkce_verifier_ct = :pkceVerifierCt,
                        browser_binding_hash = :browserBindingHash
                    WHERE launch_ticket_hash = :launchTicketHash
                    """)
                    .param("stateHash", bound.stateHash())
                    .param("keyId", bound.keyId())
                    .param("pkceVerifierIv", bound.pkceVerifierIv())
                    .param("pkceVerifierCt", bound.pkceVerifierCt())
                    .param("browserBindingHash", bound.browserBindingHash())
                    .param("launchTicketHash", launchTicketHash)
                    .update();

            return Optional.of(bound);
        });
    }

    public Optional<PendingFlowRecord> consumePendingState(
            String stateHash,
            String serviceId,
            String browserBindingHash
    ) {
        Objects.requireNonNull(stateHash, "stateHash must not be null");
        Objects.requireNonNull(serviceId, "serviceId must not be null");
        Objects.requireNonNull(browserBindingHash, "browserBindingHash must not be null");

        Timestamp now = toTimestamp(clock.instant());
        return transactionTemplate.execute(status -> jdbcClient.sql("""
                DELETE FROM oauth_pending_flows
                WHERE state_hash = :stateHash
                  AND service_id = :serviceId
                  AND browser_binding_hash = :browserBindingHash
                  AND launch_consumed_at IS NOT NULL
                  AND expires_at > :now
                RETURNING state_hash, launch_ticket_hash, owner_id, service_id, key_id,
                          pkce_verifier_iv, pkce_verifier_ct, browser_binding_hash,
                          launch_consumed_at, expires_at, created_at
                """)
                .param("stateHash", stateHash)
                .param("serviceId", serviceId)
                .param("browserBindingHash", browserBindingHash)
                .param("now", now)
                .query(JdbcTokenVault::mapPendingFlowRecord)
                .optional());
    }

    public List<OAuthTokenRecord> findTokensNotUsingKey(String activeKeyId, int limit) {
        return findTokensNotUsingKey(activeKeyId, "", "", limit);
    }

    public List<OAuthTokenRecord> findTokensNotUsingKey(
            String activeKeyId,
            String afterOwnerId,
            String afterServiceId,
            int limit
    ) {
        Objects.requireNonNull(activeKeyId, "activeKeyId must not be null");
        if (limit <= 0) {
            throw new IllegalArgumentException("limit must be > 0");
        }
        String cursorOwner = afterOwnerId == null ? "" : afterOwnerId;
        String cursorService = afterServiceId == null ? "" : afterServiceId;
        return jdbcClient.sql("""
                SELECT owner_id, service_id, status, key_id,
                       access_token_iv, access_token_ct,
                       refresh_token_iv, refresh_token_ct,
                       token_type, scopes,
                       access_token_expires_at, refresh_token_expires_at,
                       last_error_code, version, updated_at
                FROM oauth_tokens
                WHERE key_id <> :activeKeyId
                  AND (owner_id > :afterOwnerId OR (owner_id = :afterOwnerId AND service_id > :afterServiceId))
                ORDER BY owner_id, service_id
                LIMIT :limit
                """)
                .param("activeKeyId", activeKeyId)
                .param("afterOwnerId", cursorOwner)
                .param("afterServiceId", cursorService)
                .param("limit", limit)
                .query(JdbcTokenVault::mapTokenRecord)
                .list();
    }

    /**
     * Re-encrypts stored access/refresh ciphertexts under a new {@code key_id} without incrementing
     * the semantic token {@code version}. Gating on both {@code version = :expectedVersion} and
     * {@code key_id = :expectedKeyId} prevents key rotation from clobbering concurrent token
     * refreshes, causing spurious CAS conflicts that discard rotated refresh tokens, or masking
     * 401 force-refresh version checks.
     */
    public boolean reencryptToken(OAuthTokenRecord updated, long expectedVersion, String expectedKeyId) {
        Objects.requireNonNull(updated, "updated must not be null");
        Objects.requireNonNull(expectedKeyId, "expectedKeyId must not be null");
        return Boolean.TRUE.equals(transactionTemplate.execute(status -> {
            int rows = jdbcClient.sql("""
                    UPDATE oauth_tokens
                    SET key_id = :keyId,
                        access_token_iv = :accessTokenIv,
                        access_token_ct = :accessTokenCt,
                        refresh_token_iv = :refreshTokenIv,
                        refresh_token_ct = :refreshTokenCt,
                        updated_at = now()
                    WHERE owner_id = :ownerId
                      AND service_id = :serviceId
                      AND version = :expectedVersion
                      AND key_id = :expectedKeyId
                    """)
                    .param("keyId", updated.keyId())
                    .param("accessTokenIv", updated.accessTokenIv())
                    .param("accessTokenCt", updated.accessTokenCt())
                    .param("refreshTokenIv", updated.refreshTokenIv())
                    .param("refreshTokenCt", updated.refreshTokenCt())
                    .param("ownerId", updated.ownerId())
                    .param("serviceId", updated.serviceId())
                    .param("expectedVersion", expectedVersion)
                    .param("expectedKeyId", expectedKeyId)
                    .update();
            return rows == 1;
        }));
    }

    public boolean deletePendingStateIfPresent(String stateHash, String serviceId, String browserBindingHash) {
        if (stateHash == null || stateHash.isBlank()
                || serviceId == null || serviceId.isBlank()
                || browserBindingHash == null || browserBindingHash.isBlank()) {
            return false;
        }
        return Boolean.TRUE.equals(transactionTemplate.execute(status -> {
            int rows = jdbcClient.sql("""
                    DELETE FROM oauth_pending_flows
                    WHERE state_hash = :stateHash
                      AND service_id = :serviceId
                      AND browser_binding_hash = :browserBindingHash
                    """)
                    .param("stateHash", stateHash)
                    .param("serviceId", serviceId)
                    .param("browserBindingHash", browserBindingHash)
                    .update();
            return rows > 0;
        }));
    }

    private static OAuthTokenRecord mapTokenRecord(ResultSet rs, int rowNum) throws SQLException {
        return new OAuthTokenRecord(
                rs.getString("owner_id"),
                rs.getString("service_id"),
                OAuthTokenRecord.Status.valueOf(rs.getString("status")),
                rs.getString("key_id"),
                rs.getBytes("access_token_iv"),
                rs.getBytes("access_token_ct"),
                rs.getBytes("refresh_token_iv"),
                rs.getBytes("refresh_token_ct"),
                rs.getString("token_type"),
                rs.getString("scopes"),
                toInstant(rs.getObject("access_token_expires_at", OffsetDateTime.class)),
                toInstant(rs.getObject("refresh_token_expires_at", OffsetDateTime.class)),
                rs.getString("last_error_code"),
                rs.getLong("version"),
                toInstant(rs.getObject("updated_at", OffsetDateTime.class))
        );
    }

    private static OAuthTokenStatusRecord mapTokenStatusRecord(ResultSet rs, int rowNum) throws SQLException {
        return new OAuthTokenStatusRecord(
                rs.getString("owner_id"),
                rs.getString("service_id"),
                OAuthTokenRecord.Status.valueOf(rs.getString("status")),
                rs.getString("key_id"),
                rs.getBoolean("has_refresh_token"),
                rs.getString("token_type"),
                rs.getString("scopes"),
                toInstant(rs.getObject("access_token_expires_at", OffsetDateTime.class)),
                toInstant(rs.getObject("refresh_token_expires_at", OffsetDateTime.class)),
                rs.getString("last_error_code"),
                rs.getLong("version"),
                toInstant(rs.getObject("updated_at", OffsetDateTime.class)),
                toInstant(rs.getObject("last_refreshed_at", OffsetDateTime.class)),
                rs.getInt("consecutive_refresh_failures"),
                rs.getString("refresh_lease_owner"),
                toInstant(rs.getObject("refresh_lease_until", OffsetDateTime.class))
        );
    }

    private static PendingFlowRecord mapPendingFlowRecord(ResultSet rs, int rowNum) throws SQLException {
        String stateHash = rs.getString("state_hash");
        String browserBindingHash = rs.getString("browser_binding_hash");
        return new PendingFlowRecord(
                stateHash == null ? null : stateHash.trim(),
                rs.getString("launch_ticket_hash").trim(),
                rs.getString("owner_id"),
                rs.getString("service_id"),
                rs.getString("key_id"),
                rs.getBytes("pkce_verifier_iv"),
                rs.getBytes("pkce_verifier_ct"),
                browserBindingHash == null ? null : browserBindingHash.trim(),
                toInstant(rs.getObject("launch_consumed_at", OffsetDateTime.class)),
                toInstant(rs.getObject("expires_at", OffsetDateTime.class)),
                toInstant(rs.getObject("created_at", OffsetDateTime.class))
        );
    }

    private static Timestamp toTimestamp(Instant instant) {
        return instant == null ? null : Timestamp.from(instant);
    }

    private static Instant toInstant(OffsetDateTime odt) {
        return odt == null ? null : odt.toInstant();
    }

    public record DeleteResult(int tokensDeleted, int pendingFlowsDeleted) {
    }
}
