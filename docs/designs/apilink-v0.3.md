# ApiLink v0.3 — In-App Proactive OAuth Token Refresh

*   **Author:** ag
*   **Status:** Implemented
*   **Date:** 2026-12-18

--------------------------------------------------------------------------------

## Overview

ApiLink v0.2 refreshes an `oauth2-authorization-code` token only when a tool call needs it (the access token is inside `refresh-skew-seconds` of expiry, or the upstream returns `401`). If nobody calls the service for a while, some providers let the refresh token lapse, and the next call fails with `REAUTH_REQUIRED`.

v0.3 adds a **background refresher inside the ApiLink process**. While the app is running, it refreshes every idle `ACTIVE` token on a schedule. With 2 instances sharing one PostgreSQL database, a **per-row lease in PostgreSQL** makes sure only one instance spends a given refresh token at a time. No external scheduler or service is involved.

## The Problem

1. **Idle refresh-token expiry.** Providers with sliding refresh-token expiry drop the token if it is not used for a while. v0.2 only uses it when a tool call happens.
2. **Two instances can spend the same refresh token.** The v0.2 lock in `OAuth2TokenCoordinator` is per JVM. The version check on save only stops two instances from both *saving*; it does not stop both from sending the same single-use refresh token to the provider. Some providers then reject the second call, and some revoke the whole token family on reuse.
3. **Unknown refresh-token lifetime.** Many providers (X, for example) do not return `refresh_token_expires_in`, so `refresh_token_expires_at` is `NULL` and v0.2 has no rule for when to refresh an idle token.
4. **Slow failure discovery.** A revoked or expired token is only noticed when an agent next calls the tool.

## Goals

*   Refresh every `ACTIVE` vaulted token on a keep-alive interval (default **12 hours** when the provider does not report a refresh-token expiry) while the app runs, with no tool traffic needed.
*   Make sure two or more instances never send the same refresh token to the provider at the same time, for both background and request-time refreshes.
*   Keep the database connection out of every outbound HTTP call, and keep all background work bounded (one thread, capped rows per sweep).
*   Tell transient failures, client misconfiguration, and dead grants apart, and only mark a connection `REAUTH_REQUIRED` when the grant is really dead.
*   Be **enabled by default** when `apilink.oauth.enabled=true`, with a per-service opt-out. `apilink.oauth.enabled=false` keeps zero scheduler, JDBC, and Flyway beans.

## Non-Goals

*   Preventing expiry while **all** instances are down for longer than the provider's refresh-token lifetime.
*   Extending providers whose refresh tokens have an **absolute** lifetime. See the assumption below.
*   `oauth2-client-credentials` (no refresh token; tokens are minted on demand).
*   An external scheduler, an external token service, or a new admin "refresh now" endpoint.
*   Automatic browser re-authorization. Recovery from `REAUTH_REQUIRED` is still `POST /admin/oauth/{serviceId}/start`.
*   Worker pools or per-sweep tuning knobs. See "Known Limits".

## Key Assumption

Refreshing only keeps a connection alive if the provider uses **sliding** refresh-token expiry (each refresh returns a refresh token with a new lifetime). For providers with an absolute cap, the scheduler adds no value and only adds rotation risk; set `background-refresh-enabled: false` for those services. Before enabling a service, check its provider's refresh-token policy.

## Resolved Decisions

| Question | Decision |
| :--- | :--- |
| Enabled by default? | Yes, when `apilink.oauth.enabled=true`. Per-service opt-out. |
| Default refresh interval when `refresh_token_expires_at` is unknown | **12 hours**, measured from `last_refreshed_at` (2 provider calls per day per service). Configurable per service, range 1..720 hours. See "Choosing the interval" in section 3. |
| Lease TTL | **Derived, not configured**: OAuth HTTP client `connect-timeout + read-timeout + 30s`, minimum 60s. This is longer than the worst-case HTTP call plus the Tx2 retries, so a healthy refresh never outlives its lease. |

## Critical User Journeys (CUJs)

### CUJ 1: Idle connection stays alive across 2 instances

*   **Given**: 2 instances share PostgreSQL; service `x` is `ACTIVE` and has had no tool calls for 24 hours.
*   **When**: `last_refreshed_at + keep-alive-interval` passes.
*   **Then**: Exactly one instance claims the row lease, calls the provider once, saves the new tokens, and releases the lease. The other instance sees the row as leased or no longer due and skips it.

### CUJ 2: Provider outage or rate limit

*   **Given**: A due token, and the provider returns `429` (with `Retry-After`) or `5xx`/timeout.
*   **When**: The scheduler attempts the refresh.
*   **Then**: The token stays `ACTIVE`. The lease is released with a "not before" time (`Retry-After`, or exponential backoff capped at 1 hour). Tool calls still work because the request path ignores backoff.

### CUJ 3: Restart after maintenance

*   **Given**: Both instances were down; service `a`'s grant died meanwhile, service `b` is still valid but overdue.
*   **When**: The instances start.
*   **Then**: The first sweep (10 s after startup, plus jitter) finds both overdue. `b` is refreshed. `a` gets `invalid_grant`, becomes `REAUTH_REQUIRED`, and an alert fires before any agent call fails. There is no separate "catch-up" mode.

### CUJ 4: Misconfigured client secret

*   **Given**: A bad `client-secret` or `client-auth-method` is deployed.
*   **When**: The provider answers `invalid_client` on a refresh.
*   **Then**: The token stays `ACTIVE` (the grant is probably fine). The sweep backs off and raises a `client_config_error` alert. Fixing the config and restarting recovers without re-linking. v0.2 would mark every service `REAUTH_REQUIRED` here.

## Technical Plan (Architecture)

### 1. Data flow

```text
 Instance 1                          Instance 2
 ┌──────────────────────┐            ┌──────────────────────┐
 │ Scheduler (1 thread) │            │ Scheduler (1 thread) │
 │ every 60s            │            │ every 60s            │
 └─────────┬────────────┘            └─────────┬────────────┘
           │ 1. list candidates (no ciphertext)│
           │ 2. due? (last_refreshed_at +      │
           │    interval <= now)               │
           │ 3. atomic claim: UPDATE ... WHERE │
           │    version = :v AND lease free    │
           ▼                                   ▼
        ┌──────────────────────────────────────────┐
        │ PostgreSQL oauth_tokens                  │
        │ rows claimed = 1 wins, 0 skips           │
        └──────────────────────────────────────────┘
           │ (connection released)
           ▼
   OAuth2TokenClient -> provider token endpoint
           │
           ▼
   Tx2: UPDATE ... WHERE version = :v AND refresh_lease_owner = :me
        (new tokens, last_refreshed_at = now(), lease cleared)
```

The scheduler does not talk to the provider itself. It calls `OAuth2TokenCoordinator` in a new `BACKGROUND` mode, so it reuses the same stripe lock, encryption, Tx2 retries, and error mapping as request-time refreshes.

### 2. Schema: `V3__oauth_token_refresh_leasing.sql`

```sql
ALTER TABLE oauth_tokens
    ADD COLUMN refresh_lease_owner          VARCHAR(64),
    ADD COLUMN refresh_lease_until          TIMESTAMPTZ,
    ADD COLUMN consecutive_refresh_failures INT         NOT NULL DEFAULT 0,
    ADD COLUMN last_refreshed_at            TIMESTAMPTZ NOT NULL DEFAULT now();

UPDATE oauth_tokens SET last_refreshed_at = updated_at;
```

No new index: the table has one row per linked `(owner, service)`, so a scan is cheap.

One column pair serves two purposes:

*   **Active lease:** `refresh_lease_owner` is set and `refresh_lease_until` is in the future. Both background and request-time refreshes respect it.
*   **Backoff:** `refresh_lease_owner` is `NULL` and `refresh_lease_until` is in the future. Only the **background** path respects it. The request path ignores backoff, so a provider outage never blocks a live tool call from trying.

All time comparisons for leases use PostgreSQL `now()` inside the SQL, never the app clock, so clock skew between instances cannot break a lease. Only the coarse "is it due" check (hours) uses the app clock.

### 3. Refresh policy

Configuration (defaults in `application.yaml`):

```yaml
apilink:
  oauth:
    background-refresh:
      enabled: true               # global switch (default true)
  services:
    x:
      auth:
        background-refresh-enabled: true     # optional, inherits global
        keep-alive-interval-hours: 12        # default 12, range 1..720
```

Hardcoded constants (not configurable, to keep the surface small): sweep every 60 s, first sweep 10 s after startup plus 0..3 s jitter, at most 25 rows per sweep (oldest `last_refreshed_at` first), one scheduler thread.

A row is **due** when `status = ACTIVE`, it has a refresh token, the service has background refresh enabled, and `now >= last_refreshed_at + wait`, where:

*   `refresh_token_expires_at` is `NULL` (provider reports no expiry): `wait = keep-alive-interval` (default 12 h).
*   `refresh_token_expires_at` is known: `wait = min(keep-alive-interval, (refresh_token_expires_at - last_refreshed_at) / 2)`, with a floor of 15 minutes. The token is refreshed after at most half of its reported lifetime, so a short-lived refresh token is never left to run out, and a very short reported lifetime cannot cause a refresh storm.

The scheduler loads candidates through a ciphertext-free projection, filters in Java, then claims rows one at a time.

**Choosing the interval.** The 12 h default is a rate-limit and safety trade-off:

*   It costs 2 provider calls per day per service, far below any token-endpoint rate limit I know of, and leaves room for `429` backoff.
*   It protects against idle refresh-token lifetimes of about 24 h or longer, which covers common providers (typically days to months).
*   If a provider's idle refresh-token lifetime is shorter than about 24 h, lower `keep-alive-interval-hours` for that service to at most one third of that lifetime, so at least two attempts fit before expiry. At 1 h the cost is 24 calls per day per service; do not go lower.

### 4. Claiming and committing

*   **Claim (one row):** `UPDATE oauth_tokens SET refresh_lease_owner = :me, refresh_lease_until = now() + :lease WHERE owner_id = :o AND service_id = :s AND status = 'ACTIVE' AND version = :v AND (refresh_lease_owner IS NULL OR refresh_lease_until <= now())`. Background claims also require `(refresh_lease_until IS NULL OR refresh_lease_until <= now())` so they honor backoff. One row updated means the claim succeeded. This is a single atomic statement, so `FOR UPDATE SKIP LOCKED` is not needed: the lease column, not a row lock, protects the HTTP call.
*   **Commit (Tx2):** the existing version check plus `AND refresh_lease_owner = :me`. The check is on **owner**, not on lease time. If our lease expired but nobody else claimed the row, the commit still succeeds, which avoids losing a refresh token the provider already rotated. If a peer claimed it, the commit is rejected.
*   **Release on failure:** a transient failure sets `refresh_lease_owner = NULL`, `refresh_lease_until = now() + backoff`, and increments `consecutive_refresh_failures`. Success resets it to 0.
*   **Every exit path releases the lease** (`finally`). A hard crash is covered by lease expiry.

### 5. Request path

`OAuth2TokenCoordinator.refreshSingleFlight(...)` gains the same claim step after its existing re-read under the stripe lock:

1.  If the row is leased by a peer, poll the row every 250 ms for at most 5 s (shorter than the existing 10 s stripe lock timeout). If the peer's commit changed the version, return the fresh token without calling the provider.
2.  If the wait times out, throw the existing "refresh busy; retry shortly" rate-limited error (`retryAfter` 5 s).
3.  If the peer released with backoff (failed), the request claims the row itself and tries.

### 6. Failure handling

| Provider response | Background path | Request path |
| :--- | :--- | :--- |
| Success | Save, lease cleared, failures = 0 | Same |
| `invalid_grant`, or no refresh token | `REAUTH_REQUIRED`, `OAUTH_REAUTH_REQUIRED` event | Same (unchanged) |
| `invalid_client`, `unauthorized_client`, `invalid_scope`, `unsupported_grant_type`, `invalid_request` | Stay `ACTIVE`, backoff, `client_config_error` | **Changed:** stay `ACTIVE`, throw non-reauth upstream error. Was `REAUTH_REQUIRED`. |
| `429` | Stay `ACTIVE`, backoff = `Retry-After` | Existing behavior |
| `5xx`, timeout, malformed JSON | Stay `ACTIVE`, backoff = `min(1h, 60s * 2^(n-1))` ±20% | Existing behavior |

The `invalid_client` change applies to both paths on purpose. If only the background path changed, the first tool call after a bad deploy would still mark the service `REAUTH_REQUIRED`.

### 7. Shutdown

`OAuth2BackgroundRefreshScheduler` implements `SmartLifecycle` with phase `OAuth2TokenCoordinator.SHUTDOWN_PHASE + 100`. Lifecycle beans stop in descending phase order, so the scheduler stops first: it stops scheduling, finishes the in-flight refresh (waiting at most 20 s of the 25 s shutdown phase), and only then does the coordinator start rejecting work. The scheduler is created only when `apilink.oauth.enabled=true`.

### 8. Observability

*   One counter: `apilink.oauth.background.refresh` with tags `service` and `outcome` = `success | rate_limited | transient_error | client_config_error | reauth_required | lease_lost`. Both tags are bounded.
*   Audit: one new ECS event `OAUTH_BACKGROUND_REFRESH` (outcome and error code, no secrets). Existing `OAUTH_REAUTH_REQUIRED` and refresh-failed events are reused.
*   `GET /admin/oauth/status` adds `lastRefreshedAt` and `consecutiveRefreshFailures` per service (`lastErrorCode` already exists).
*   Suggested alerts: any `client_config_error`; any `reauth_required`; `transient_error` for the same service for more than 3 consecutive sweeps (use `consecutiveRefreshFailures`).

## Risks, Bottlenecks & Known Limits

| # | Issue | Impact | Handling |
| :-- | :--- | :--- | :--- |
| 1 | **Rotated token lost on crash.** The provider rotates the refresh token, then the JVM dies or Tx2 fails after 3 retries. The new token is never saved and the old one is spent. | Connection becomes `REAUTH_REQUIRED`. This already exists in v0.2 but a timer makes it more likely. | Cannot be fully removed without storing the new token before responding. Mitigations: shutdown drain, existing Tx2 retries, an ERROR log and `tx2_persistence_failed` metric. Accepted risk; documented. |
| 2 | **Lease expires mid-call** (very slow provider). A peer claims, spends the same token, and one side gets `invalid_grant`. | Lost connection. | Lease is longer than the HTTP timeouts plus Tx2 retries, and Tx2 checks lease **owner**. `lease_lost` outcome makes it visible. |
| 3 | **Single scheduler thread.** A slow provider (≈18 s worst case per call) delays the rest of the sweep. | With N due rows in a provider outage, a sweep takes up to N × 18 s. | Sweep capped at 25 rows; rows are retried next sweep. Sized for roughly 100 linked `(owner, service)` rows. Above that, add a small worker pool (future work). |
| 4 | **Request-path wait holds a stripe lock** for up to 5 s while a peer holds the lease. | Other keys on the same 1-of-256 stripe can wait. | Wait is capped at 5 s and only occurs while a refresh is genuinely in flight. |
| 5 | **Both instances sweep every 60 s.** | One extra projection query per minute per instance; claims are atomic, so no double refresh. | Negligible. Start jitter spreads the two instances. |
| 6 | **HikariCP (max 10).** | Scheduler uses at most one connection, briefly, for the projection and for each claim and commit. Never held across HTTP. | No change needed. |
| 7 | **Provider rate limits.** | The 12 h default is 2 calls per day per service. A 1 h setting is 24 per day. Neither is near typical token-endpoint limits. | The interval is per service, has a 1 h minimum, and a 15 min floor applies when the provider reports a short lifetime. `429` honors `Retry-After`. |
| 8 | **Absolute-lifetime providers.** | Scheduler gives no benefit. | Per-service opt-out; documented assumption. |
| 9 | **Dead grant discovered late.** If a provider kills a grant for reasons other than idleness (user revokes), the next sweep finds it, not the moment it happens. | Up to one interval of delay (12 h by default). | Acceptable; faster than discovery by an agent call. Lower the interval for services where earlier detection matters. |

## Alternatives Considered

### Alternative A: External scheduler calling `POST /admin/oauth/refresh-due`

*   **Pros**: ApiLink stays request-driven; schedule and alerting live in cloud tooling.
*   **Cons**: Needs a separately deployed and secured scheduler; if it stops firing, tokens lapse silently.
*   **Reason for Rejection**: Rejected by author: the goal is to keep refresh inside the app.

### Alternative B: Separate token-vault / refresher service

*   **Pros**: Keep-alive is independent of ApiLink restarts; reusable by other apps.
*   **Cons**: A second deployable, an extra network and auth hop per tool call, and a hard runtime dependency.
*   **Reason for Rejection**: Rejected by author: unnecessary footprint for a 2-instance deployment.

### Alternative C: Keep the in-JVM lock and version check only

*   **Pros**: No schema change.
*   **Cons**: Two instances can still spend the same rotating refresh token.
*   **Reason for Rejection**: Rejected by author: does not guarantee single use across instances.

### Alternative D: `pg_try_advisory_lock` per token instead of lease columns

*   **Pros**: No schema change; the lock releases automatically if the connection dies.
*   **Cons**: Advisory locks live as long as a connection, which would force holding a connection across the HTTP call (violates the baseline), and they behave badly behind connection poolers.
*   **Reason for Rejection**: Rejected by author: needs a connection held during outbound HTTP.

## Non-Functional Requirements

*   **Security & Privacy:** No new token-handling paths. Refreshes reuse the OAuth HTTP client (SSRF checks, no redirects) and AAD-bound AES-GCM. Logs, metrics, and the admin status never carry token material or provider error bodies.
*   **Performance:** One thread, at most 25 refreshes per sweep, no connection held during HTTP.
*   **Rollout & Rollback:** `V3` is additive. Kill switches: `apilink.oauth.background-refresh.enabled=false` globally, or `background-refresh-enabled: false` per service.

--------------------------------------------------------------------------------

## Detailed Implementation Plan

### Target Files to Create/Modify

#### 1. `src/main/resources/db/migration/V3__oauth_token_refresh_leasing.sql` (Create)

*   **Type / Scope**: Flyway migration
*   **Proposed Changes**: Add the four columns and the backfill shown in Technical Plan section 2.
*   **Rationale**: Lease, backoff, and keep-alive state must live in PostgreSQL so both instances see it.

#### 2. `src/main/java/org/arrowcast/apilink/config/ApiLinkProperties.java` (Modify)

*   **Type / Scope**: Configuration records
*   **Proposed Changes**: Add a `backgroundRefresh` component with `enabled` (default `true`) to `OAuthProperties`. Add `backgroundRefreshEnabled` (nullable `Boolean`) and `keepAliveIntervalHours` (`Integer`, default 12) to `AuthConfig`, with defaults applied in the compact constructor and accessors like the existing `refreshSkewSeconds`.
*   **Rationale**: These are the only new knobs. Adding record components requires updating every constructor call site, including tests.

#### 3. `src/main/java/org/arrowcast/apilink/config/ApiLinkConfigValidator.java` (Modify)

*   **Type / Scope**: Boot and `--apilink.validate-only` validation
*   **Proposed Changes**: Reject `keep-alive-interval-hours` outside `1..720` for `oauth2-authorization-code` services.
*   **Rationale**: Fail closed, offline, with no DB or network.

#### 4. `src/main/java/org/arrowcast/apilink/oauth/OAuthTokenStatusRecord.java` (Modify)

*   **Type / Scope**: Ciphertext-free projection
*   **Proposed Changes**: Add `lastRefreshedAt`, `consecutiveRefreshFailures`, `refreshLeaseOwner`, `refreshLeaseUntil`.
*   **Rationale**: Used by both the scheduler's candidate list and `GET /admin/oauth/status`. Avoids widening `OAuthTokenRecord`.

#### 5. `src/main/java/org/arrowcast/apilink/oauth/JdbcTokenVault.java` (Modify)

*   **Type / Scope**: Token repository
*   **Proposed Changes**:
    *   `saveRefreshedToken(updated, expectedVersion, leaseOwner)`: also sets `last_refreshed_at = now()`, clears lease columns, resets failures, and requires `refresh_lease_owner = :leaseOwner`. Replaces the current two-argument method.
    *   `markReauthRequired(key, errorCode, expectedVersion)`: also clears the lease columns.
    *   `upsertInitialToken(...)`: sets `last_refreshed_at = now()` and clears lease and failure columns (a re-link resets state).
    *   New `tryClaimRefreshLease(key, expectedVersion, owner, leaseSeconds, honorBackoff)` returning `boolean`.
    *   New `releaseRefreshLease(key, owner, errorCode, backoffSeconds)`: sets owner `NULL`, `refresh_lease_until = now() + backoff`, increments failures, stores `last_error_code`.
    *   New `findRefreshCandidates()`: returns `List<OAuthTokenStatusRecord>` for `ACTIVE` rows with a refresh token.
    *   Extend `findAllTokenStatusesByOwner(...)` with the new columns.
*   **Rationale**: Keeps all lease and compare-and-swap SQL in one place with short transactions.

#### 6. `src/main/java/org/arrowcast/apilink/oauth/OAuth2TokenClient.java` (Modify)

*   **Type / Scope**: Error classification
*   **Proposed Changes**: Remove `invalid_client` and `unauthorized_client` from `PERMANENT_REAUTH_ERRORS` so they throw `permanentClientConfig` instead. Only `invalid_grant` stays a permanent re-auth error.
*   **Rationale**: Implements CUJ 4 for both paths.

#### 7. `src/main/java/org/arrowcast/apilink/oauth/OAuth2TokenCoordinator.java` (Modify)

*   **Type / Scope**: Shared refresh logic
*   **Proposed Changes**:
    *   Add a per-JVM `instanceId` and derive the lease length from the OAuth client timeouts (see Resolved Decisions).
    *   Add a refresh mode (`REQUEST`, `FORCE`, `BACKGROUND`) to `refreshSingleFlight`. After the existing re-read, claim the lease; apply the request-path wait (section 5) when a peer holds it. In `BACKGROUND` mode, re-check "still due" after the re-read and return without calling the provider if a request already refreshed the token.
    *   Release the lease in `finally`; call `releaseRefreshLease` on transient and client-config failures; pass the owner to `saveRefreshedToken`.
    *   Handle `permanentClientConfigError` in the refresh catch block: no `REAUTH_REQUIRED`; background mode backs off, request mode throws a non-reauth upstream error.
    *   Add public `refreshInBackground(OwnerServiceKey key)` returning an outcome enum for the scheduler.
*   **Rationale**: One code path for encryption, retries, and error mapping.

#### 8. `src/main/java/org/arrowcast/apilink/oauth/OAuth2BackgroundRefreshScheduler.java` (Create)

*   **Type / Scope**: `@Component`, `@ConditionalOnProperty(prefix = "apilink.oauth", name = "enabled", havingValue = "true")`, implements `SmartLifecycle`
*   **Proposed Changes**: Single-thread `ScheduledExecutorService`; first run after 10 s plus jitter, then every 60 s. Each sweep loads candidates, drops services that are disabled or not due, orders by oldest `last_refreshed_at`, caps at 25, and calls `refreshInBackground` per row. Increments the outcome counter and emits the audit event. Honors `background-refresh.enabled=false`. Stop behavior as in section 7.
*   **Rationale**: Only scheduling and selection logic. No token handling.

#### 9. `src/main/java/org/arrowcast/apilink/oauth/OAuth2SetupController.java` (Modify)

*   **Type / Scope**: Admin controller
*   **Proposed Changes**: Add `lastRefreshedAt` and `consecutiveRefreshFailures` to `OAuthServiceStatus`. Check the callback path's handling of `invalid_client` after the change in item 6 and keep it failing the link flow cleanly.
*   **Rationale**: Operator visibility without database access.

#### 10. `src/main/java/org/arrowcast/apilink/gateway/AuditLogger.java` (Modify)

*   **Type / Scope**: Audit and metrics
*   **Proposed Changes**: Add `logOAuthBackgroundRefresh(ownerId, serviceId, outcome, errorCode)` and the `apilink.oauth.background.refresh` counter.
*   **Rationale**: Alerting hooks for the three alert conditions above.

#### 11. `src/main/resources/application.yaml`, `README.md`, `docs/designs/apilink-v0.2.md` (Modify)

*   **Type / Scope**: Config and docs
*   **Proposed Changes**: Document the new keys with defaults. In the v0.2 doc, note that `invalid_client` handling changed in v0.3.
*   **Rationale**: Required by the repo baseline.

#### 12. Tests (Create / Modify)

*   `OAuth2BackgroundRefreshSchedulerTest` (Create): fixed `Clock`; due selection (12 h default when expiry is unknown, half-of-lifetime rule and 15 min floor when expiry is known, disabled service, row cap, ordering); outcome mapping for `429`, `5xx`, `invalid_client`, `invalid_grant`; stop waits for the in-flight refresh.
*   `OAuth2TokenCoordinatorTest` (Modify): `invalid_client` no longer marks `REAUTH_REQUIRED`; background mode skips when no longer due; lease released on every failure path.
*   `OAuth2BackgroundRefreshIT` (Create, Testcontainers): two coordinators against one database and a JDK `HttpServer` provider; assert one provider call per due token; assert Tx2 is rejected when the lease owner changed; assert request path waits on a peer lease and then returns the fresh token; assert request path ignores backoff.
*   `ApiLinkConfigValidatorTest` (Modify): interval bounds.
*   `JdbcTokenVault` tests (Modify): claim, release, owner-checked commit, and backoff semantics.

### Verification Plan

*   **Unit tests:** `./mvnw test`
*   **Integration tests:** `./mvnw verify` (V3 migration, two-instance lease test, `ApiLinkContextLoadIT` still boots with `apilink.oauth.enabled=false` and no scheduler bean).
*   **Bootless validation:** `./mvnw clean package` then `java -jar target/api-link-0.3.0-SNAPSHOT.jar --spring.profiles.active=local --apilink.validate-only=true`.
*   **Manual:** run two local instances against the local PostgreSQL and mock provider; confirm one provider call per interval per service.

## Open Questions

*   **Per-provider sliding expiry:** Confirm for each provider you use (including X) that a refresh issues a new refresh-token lifetime. If not, disable the scheduler for that service.
*   **Lease margin:** The 30 s margin is a starting value. Revisit it if `lease_lost` ever appears in production.

--------------------------------------------------------------------------------

*Drafted with EGM*
