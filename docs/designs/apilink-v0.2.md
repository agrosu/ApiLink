# ApiLink v0.2 — First Real-World OpenAPI-to-MCP Connector & Operator UX

*   **Author:** ag
*   **Status:** Implemented & Verified (Stage A Hardening + Stage B Phases 1–4 Complete)
*   **Date:** 2026-12-17
*   **Predecessor:** [`docs/designs/apilink-v0.1.md`](./apilink-v0.1.md) (`v0.1` — Implemented & Verified)
*   **Target Release:** `v0.2.0` (`io.github.agrosu:api-link`, package `io.github.agrosu.apilink`)

--------------------------------------------------------------------------------

## Overview

[`ApiLink v0.1`](./apilink-v0.1.md) proved the core security architecture of **ApiLink** against a self-contained mock OAuth 2.0 + OpenAPI 3.0 harness: SHA-256-pinned local OpenAPI compilation on native Jackson 3, conditional zero-DB startup, AES-256-GCM OAuth 2.0 token vaulting, DNS-pinned SSRF protection, Bucket4j read/write budgets, truncate-before-redact linear-time Google RE2J PII redaction, and Elastic Common Schema (ECS) structured audit logging.

**ApiLink v0.2** is the next chapter: taking the verified `v0.1` security kernel and making it **production-ready for onboarding and operating the first real-world OpenAPI 3.x services** (such as Stripe, GitHub, Jira, HubSpot, Notion, Twilio, or internal enterprise REST APIs) as MCP connectors.

`v0.2` builds in two stages:
1. **Stage A — Real-World Correctness & Hardening Baseline *(Already Implemented on `main`)*:** Closed the multi-replica OAuth compare-and-swap (CAS), query-encoding, pagination, union-schema, key-rotation, and bounded-memory gaps discovered after `v0.1`.
2. **Stage B — Strictly Vendor-Agnostic Real-World OpenAPI Engine, Browser-MCP & Operator UX *(Phases 1–4 in This Plan)*:** Delivers the complete standards-based capabilities needed to connect any real-world OpenAPI 3.x service and any desktop, backend, or browser MCP client with zero vendor-specific or LLM-specific Java code—zero-DB machine-to-machine (M2M) `oauth2-client-credentials` (RFC 6749 §4.4), operator admin introspection & unlink APIs, OpenAPI 3.x query array `explode: false` serialization, native Jackson 3 `JsonMapper` for `.json` specs, bounded `X-Rate-Limit-Reset` `429` fallback, nested pagination preservation + `next_token`/`previous_token` defaults, per-service `default-headers` / overrides / per-tool `response-projections`, opt-in fail-closed CORS on `/mcp`, and bootless `--apilink.validate-only=true` CI validation.

### Stage A: Already Merged v0.2 Hardening Baseline

The following foundational v0.2 fixes are already implemented and test-verified on `main` (`0.2.0-SNAPSHOT`):
*   **Multi-replica OAuth compare-and-swap (CAS) safety:** Version-gated `JdbcTokenVault.markReauthRequired(..., expectedVersion)` with stale-worker recovery re-read in `OAuth2TokenCoordinator`.
*   **Real-world query parameters & pagination:** Split strict path-segment traversal validation from RFC 3986 query percent-encoding (so `@`, `/`, `?`, `#` work in query filters); upgraded `PiiRedactor` to identifier-segment matching with `exclude-field-names` (preserving `nextPageToken`, `pageToken`, `tokenCount`, `emailVerified`); preserved bounded scalar sibling fields (`sourceField`, `preservedFields`) in `JsonTruncator`.
*   **Polymorphic OpenAPI schemas:** Preserved bounded multi-branch `oneOf`/`anyOf` unions (up to 8 branches + `discriminator.propertyName`) in `SelectiveSchemaCompactor` with Draft 2020-12 `NonValidationKeyword("discriminator")` in `ToolInvocationPipeline`.
*   **Vault & operational hygiene:** Flyway `V2__pending_flows_pk_and_cleanup.sql` moving `oauth_pending_flows` PK to `launch_ticket_hash` + cookie-bound error callback cleanup; active AES-GCM key rotation (`POST /admin/oauth/rotate-keys`); Caffeine-backed bounded caches + 256-stripe refresh locks; explicit `McpRequestGuardFilter` → `McpAuditFilter` ordering; `apilink.auth.rejected` metric + `http_status`/`request_path` ECS keys; and Dockerfile `HEALTHCHECK`.

--------------------------------------------------------------------------------

## The Problem

Even with the `v0.1` security kernel and Stage A hardening in place, four concrete blockers surface the moment an operator connects a **real-world third-party or internal OpenAPI 3.x API**:

1. **No Machine-to-Machine OAuth 2.0 (`oauth2-client-credentials`):** Many B2B SaaS and internal REST APIs use RFC 6749 §4.4 client credentials rather than interactive browser consent or long-lived static keys. Today, ApiLink forces operators either to mint tokens externally or stand up PostgreSQL unnecessarily.
2. **Blind Operations & No Unlink Path:** Operators can initiate an OAuth link (`POST /admin/oauth/{serviceId}/start`) and rotate encryption keys (`POST /admin/oauth/rotate-keys`), but cannot inspect which services are linked, expiring, in `REAUTH_REQUIRED`, or awaiting key rotation; cannot cleanly unlink/revoke a broken service; and cannot inspect the compiled service/tool catalog without acting as an MCP client.
3. **Real-World OpenAPI Spec Friction, Protocol Gaps & Payload Bloat:**
    *   `OpenApiCatalogLoader` parses all specs—including multi-megabyte `.json` OpenAPI files—through SnakeYAML (`YAMLMapper`), wasting heap and startup time under `-Xmx512m`; ignores OpenAPI `style: form, explode: false` comma-delimited query arrays (always repeating query keys); and rejects `application/*+json` request bodies (`application/merge-patch+json`, `application/vnd.api+json`).
    *   `OpenApiConnector` sends no default `Accept: application/json`, no `User-Agent`, and supports no static per-service `default-headers`, and ignores `X-Rate-Limit-Reset` epoch headers on `429` when `Retry-After` is absent.
    *   `PiiRedactor` redacts standard `next_token` / `previous_token` cursors, and `JsonTruncator` drops nested pagination objects (such as `meta.next_token`) while lacking per-tool response field projections and per-service rate-limit / redaction / byte-cap overrides.
    *   Real vendor specs use `/`, `.`, or `:` in `operationId` (e.g., `repos/get`, `v1.customers.list`), failing ApiLink's `^[a-zA-Z0-9_-]{1,64}$` tool-name check at boot.
4. **Browser-MCP CORS Block & Slow Onboarding Feedback Loop:**
    *   Chain 1 (`/mcp/**`) requires Bearer auth on all methods and has no CORS handler, so browser MCP clients fail on unauthenticated `OPTIONS /mcp` preflights (`401`) and cannot read responses (`Access-Control-Allow-Origin` absent).
    *   Validating a newly pinned `spec-sha256`, `expose.operation-ids`, aliases, and strict `apilink.*` YAML in CI or locally currently requires booting the full Tomcat server (and PostgreSQL when `apilink.oauth.enabled=true`).

--------------------------------------------------------------------------------

## Goals

*   **Zero-DB `oauth2-client-credentials` Auth Mode:** Add RFC 6749 §4.4 client-credentials support over the existing SSRF-hardened OAuth Apache HttpClient 5 pool with bounded in-memory Caffeine caching, single-flight refresh, and `READ`-only `401` retry-once—requiring **zero PostgreSQL dependencies**.
*   **Operator Admin Lifecycle & Introspection APIs:** Widen the admin Bearer chain to `/admin/**` and expose always-on `GET /admin/services` plus conditional (`apilink.oauth.enabled=true`) `GET /admin/oauth/status` (ciphertext-free SQL projection) and idempotent `DELETE /admin/oauth/{serviceId}`.
*   **Standards-Based OpenAPI 3.x Engine & Response Shaping:**
    *   Native Jackson 3 `JsonMapper` fast-path for `.json` specs; OpenAPI 3.x query array `style: form, explode: false` comma-delimited serialization with an `8192`-byte URI length cap; bounded `X-Rate-Limit-Reset` Unix-epoch-seconds `429` fallback; and `application/*+json` request-body media-type support.
    *   Per-service static `default-headers` (with safe defaults `Accept: application/json` and `User-Agent: ApiLink/0.2`, shared forbidden-header policy banning `Accept-Encoding` and auth collisions) and deterministic `operationId` sanitization + `expose.tool-name-aliases` (`List<ToolNameAlias>`).
    *   Nested pagination preservation in `JsonTruncator` (depth-1/depth-2 bounded scalar-leaf sibling objects + explicit truncation pagination notice), `next_token` / `previous_token` / `pagination_token` added to both Java and `application.yaml` defaults (retaining RE2J value scanning), per-service overrides (`max-response-return-bytes`, `rate-limit`, strictly additive `pii-redaction`), and per-tool `expose.response-projections` (`Project -> Truncate -> Redact`).
*   **Opt-In Fail-Closed Browser-MCP CORS & Bootless CI Validation:**
    *   Pre-auth `McpCorsFilter` on Chain 1 (`/mcp`, `/mcp/**`) strictly gated by validated `apilink.security.allowed-mcp-origins` (zero CORS when empty; never on `/admin/**` or `/oauth/**`; duplicate-`Origin` fail-closed; bounded preflight rate limit; full `AuditLogger` telemetry).
    *   Bootless `--apilink.validate-only=true` validation via a dedicated minimal Spring context (zero Tomcat ports, zero DB connection, clean stdout summary, multi-service error aggregation).
*   **Strict Agnostic Packaging Boundary:** Any real-world validation harness (such as an external browser client + locally downloaded SHA-256-pinned third-party OpenAPI spec) lives strictly outside `src/main/` and the packaged JAR, keeping ApiLink 100% vendor- and LLM-agnostic.

## Non-Goals (Deferred to v0.3+)

*   **No Human-in-the-Loop (HITL) Approval Queue / UI or `DELETE` Unbanning:** `DELETE` operations remain hard-banned at boot; async approval workflows for `WRITE` and `DESTRUCTIVE` tools are deferred to `v0.3`.
*   **No Multi-Tenant / Multi-Owner Caller Identity:** Runtime MCP callers remain single-owner (`ownerId = "default"`). Signed JWT Resource Server claim extraction and scoped MCP tokens are deferred to `v0.3+`.
*   **No Distributed `RateLimiter` or AWS KMS `TokenCipher`:** In-memory per-instance Bucket4j and env/Secrets-Manager AES-256-GCM key rings remain the `v0.2` implementations behind the existing `RateLimiter` and `TokenCipher` SPIs.
*   **No Non-OpenAPI Vendor Connectors or Private-VPC `/exchange`:** Shopify GraphQL, QuickBooks `/query`, and dynamic tenant discovery (`instance_url`, `cloudid`, `realmId`) remain deferred to `v0.3+`.

--------------------------------------------------------------------------------

## Critical User Journeys (CUJs)

*(Continuing directly from CUJ 1–3 in [`docs/designs/apilink-v0.1.md`](./apilink-v0.1.md#critical-user-journeys-cujs).)*

### CUJ 4: Operator Onboards a Real-World OpenAPI 3.x Spec With Dry-Run Validation, Aliases, Projections & Per-Service Overrides

*   **Given:** An operator downloads a third-party OpenAPI 3.x spec containing slashed/dotted `operationId` values (e.g., `repos/get`, `issues/create`) and verbose 50 KB item payloads, computes `spec-sha256`, and configures `tool-name-aliases`, `response-projections` (`include-fields`), per-service `rate-limit`, and additive `pii-redaction` rules.
*   **When:** The operator runs `java -jar target/api-link-0.2.0-SNAPSHOT.jar --apilink.validate-only=true` in CI or locally (without PostgreSQL or free ports `8080`/`8081`), then starts ApiLink and an MCP client calls the compiled tool.
*   **Then:** `--apilink.validate-only=true` validates every service, SHA-256 pin, alias, projection path, RE2J regex, and Draft 2020-12 JSON Schema, aggregates any violations across all services on `stderr` (exit `1`), or prints a clean secret-free `VALID` tool summary on `stdout` (exit `0`). At runtime, `ResponseProjector` strips unused fields before `JsonTruncator` and service-scoped `PiiRedactor`, allowing far more records to fit cleanly inside the per-service byte budget while redacting all global and service-specific PII on both `2xx` responses and `4xx`/`5xx` upstream errors.

### CUJ 5: Zero-DB Machine-to-Machine Service Connects via `oauth2-client-credentials`

*   **Given:** ApiLink runs with `apilink.oauth.enabled=false` (zero PostgreSQL / Flyway beans) and a `billing` service configured with `auth.type: oauth2-client-credentials`, `token-url`, `client-id`, `client-secret`, `scopes`, and `extra-token-params`.
*   **When:** Concurrent MCP clients invoke `billing__listInvoices` on cold start, and later an upstream `401` occurs when the provider revokes a cached token early.
*   **Then:** Concurrent callers coalesce behind a single-flight token fetch over the SSRF-hardened OAuth HttpClient 5 pool, cache the access token in Caffeine with proactive skew refresh, and execute the `READ` tool cleanly. On upstream `401`, `ToolInvocationPipeline` triggers `forceRefreshIfVersionMatches` (guarded by a 30s epoch cooldown) and retries the `READ` call once. Permanent RFC 6749 §5.2 config errors (`invalid_client`, `invalid_scope`) evict any stale cached token and fail closed with non-retryable `UPSTREAM_ERROR`.

### CUJ 6: Operator Audits Service Catalog, Checks OAuth Vault Status & Unlinks a Service

*   **Given:** ApiLink runs with admin Bearer authentication enabled alongside static, client-credentials, and `oauth2-authorization-code` services.
*   **When:** The operator calls `GET /admin/services`, `GET /admin/oauth/status`, and `DELETE /admin/oauth/shop` using the admin Bearer token.
*   **Then:** `GET /admin/services` returns deterministic, secret-free metadata for every configured service and active MCP tool; `GET /admin/oauth/status` queries only non-ciphertext columns from PostgreSQL and reports `ACTIVE` / `REAUTH_REQUIRED` / `UNLINKED` plus `needsKeyRotation`; and `DELETE /admin/oauth/shop` acquires the per-key stripe lock, removes `oauth_tokens` and `oauth_pending_flows` transactionally, clears the force-refresh cooldown epoch, emits `OAUTH_UNLINKED`, and returns idempotent `200 OK` (`Cache-Control: no-store`).

--------------------------------------------------------------------------------

## Technical Plan (Architecture)

### 1. Security & Architecture Invariants (Preserved From v0.1)

All `v0.1` non-negotiables remain strictly enforced:

1. **Conditional Zero-DB Footprint Preserved:** When `apilink.oauth.enabled=false`, ApiLink must boot with zero JDBC/DataSource/Flyway beans—even when services use `oauth2-client-credentials`, `GET /admin/services`, per-service overrides, or `response-projections`.
2. **Fail-Closed Strict Binding:** `apilink.*` retains `ignoreUnknownFields = false`. Every new property is validated at startup by `ApiLinkConfigValidator`.
3. **Secrets Hygiene:** No secrets (`client-secret`, `value`, access tokens, refresh tokens, ciphertexts, IVs) may appear in `GET /admin/services`, `GET /admin/oauth/status`, `--apilink.validate-only=true` output, logs, or `toString()`.
4. **SSRF & Host Allowlist Parity:** `oauth2-client-credentials` token requests execute strictly over the dedicated SSRF-hardened `oauthHttpClient` pool with `AllowedHostsInterceptor` (`token-url` host must be in `allowed-hosts`), disabled redirects/retries/decompression, and `256 KiB` response cap.
5. **Redaction Cannot Be Bypassed:**
   - Per-service `pii-redaction` overrides are **strictly additive only** (`extra-field-names`, `extra-custom-re2j-patterns`)—a service cannot disable or exempt global PII redaction.
   - `ResponseProjector` executes **before** `JsonTruncator` and `PiiRedactor` so every surviving projected field still passes through linear-time RE2J redaction and final byte-budget enforcement.

### 2. Updated Runtime Architecture

```mermaid
flowchart LR
    Client["External MCP Client"] -->|"/mcp/**"| SecMCP["Chain 1: Runtime Bearer + Guard + Audit"]
    Owner["Operator / CI"] -->|"/admin/**"| SecAdmin["Chain 2: Admin Bearer"]
    Owner -->|"Browser Launch & Callback"| SecPub["Chain 3: /oauth/** -> denyAll()"]

    subgraph ApiLink["ApiLink v0.2 Container (Java 21 / Spring Boot 4.2 WebMVC)"]
        SecMCP --> MCP["Stateless MCP Adapter"]
        SecAdmin --> AdminSvc["AdminServiceController (GET /admin/services)"]
        SecAdmin --> OAuthCtrl["OAuth2SetupController (start, status, unlink, rotate-keys)"]
        SecPub --> OAuthCtrl

        MCP --> Pipe["ToolInvocationPipeline<br/>(Policy -> Schema -> RateLimit -> Creds -> Project -> Truncate -> Redact -> Audit)"]
        Pipe --> Creds["CompositeCredentialProvider"]
        Creds -->|"static-header"| Static["Static Header"]
        Creds -->|"oauth2-client-credentials<br/>(Zero-DB)"| M2M["OAuth2ClientCredentialsCoordinator"]
        Creds -->|"oauth2-authorization-code<br/>(Conditional DB)"| OAuth["OAuth2TokenCoordinator"]
        Pipe --> Catalog["OpenApiConnector"]
    end

    M2M -->|"OAuth HttpClient 5"| IdP["Upstream OAuth 2.0 IdP"]
    OAuth -->|"OAuth HttpClient 5"| IdP
    OAuth --> PG[("PostgreSQL (Optional)")]
    OAuthCtrl --> PG
    Catalog -->|"OpenAPI HttpClient 5"| API["Upstream OpenAPI 3.x Service"]
```

---

### 3. Pillar 1: `oauth2-client-credentials` Auth Mode (Zero-DB)

#### 3.1 Configuration Schema

```yaml
apilink:
  services:
    billing:
      spec-path: file:/etc/apilink/specs/billing-oas30.yaml
      spec-sha256: "<64-char-hex>"
      base-url: https://api.billing.example.com
      allowed-hosts:
        - api.billing.example.com
        - auth.billing.example.com
      auth:
        type: oauth2-client-credentials
        token-url: https://auth.billing.example.com/oauth/token
        client-id: ${BILLING_CLIENT_ID}
        client-secret: ${BILLING_CLIENT_SECRET}
        client-auth-method: client_secret_basic # client_secret_basic | client_secret_post (NOT 'none')
        scopes: [invoices.read]
        scope-delimiter: " "
        refresh-skew-seconds: 60
        extra-token-params:
          audience: https://api.billing.example.com
      expose:
        operation-ids: [listInvoices]
```

#### 3.2 Startup Validation (`ApiLinkConfigValidator`)

Add `TYPE_OAUTH2_CLIENT_CREDENTIALS = "oauth2-client-credentials"` and `isOAuth2ClientCredentials()` to `ApiLinkProperties.AuthConfig`.

When `auth.isOAuth2ClientCredentials()`:
- Does **not** require `apilink.oauth.enabled=true`.
- `token-url` must be a valid absolute URL (`https://`, or `http://` under `local` profile), no userinfo, host in `allowed-hosts`.
- `client-id` and `client-secret` must be non-blank.
- `client-auth-method` must be `client_secret_basic` or `client_secret_post` (**reject `"none"`**—RFC 6749 §4.4 requires confidential client authentication).
- `refresh-skew-seconds >= 0`.
- Reject mixed fields: must not set `authorize-url`, `pkce-enabled` (non-null), `extra-authorize-params` (non-empty), `header-name`, `header-prefix`, or `value`.

#### 3.3 HTTP Pool & Token Client Changes

- **`SharedHttpClientConfig.buildServiceRestClients`:** Build a per-service `oauthClient` whenever `service.auth().isOAuth2AuthorizationCode() || service.auth().isOAuth2ClientCredentials()`.
- **`OAuth2TokenClient`:**
  - Remove `@ConditionalOnProperty(prefix = "apilink.oauth", ...)` so `OAuth2TokenClient` is always available (it has zero JDBC/DB dependencies—only `ApiLinkProperties`, `ServiceRestClients`, `BoundedStreamReader`, `ObjectMapper`).
  - Unconditionally add `"scope"` to `RESERVED_FORM_KEYS` (matching `OAuth2SetupController.RESERVED_AUTHORIZE_PARAMS`) so scopes are configured strictly via `auth.scopes`.
  - Keep `requireOAuthAuthConfig(String serviceId)` strictly for `oauth2-authorization-code` methods and add a separate `requireClientCredentialsAuthConfig(String serviceId)` enforcing `auth.isOAuth2ClientCredentials()`.
  - Add permanent client-credentials error classification (`invalid_client`, `unauthorized_client`, `invalid_scope`, `unsupported_grant_type`, `invalid_request` — RFC 6749 §5.2) via `TokenExchangeException.isPermanentClientConfigError()` so permanent 4xx token-endpoint misconfigurations are never marked retryable. *(Note: in v0.3, `invalid_client` and `unauthorized_client` were also removed from `PERMANENT_REAUTH_ERRORS` on the authorization-code refresh path so client misconfiguration no longer marks healthy grants `REAUTH_REQUIRED`; see `docs/designs/apilink-v0.3.md`.)*
  - Add `public TokenResponse requestClientCredentialsToken(String serviceId)`:
    - Calls `requireClientCredentialsAuthConfig(serviceId)`.
    - Builds form `grant_type=client_credentials`, adds `scope` joined by `auth.effectiveScopeDelimiter()` when `!auth.scopes().isEmpty()`, applies `client_secret_basic` / `client_secret_post`, and appends non-reserved `extra-token-params`.
    - Reuses `executeTokenRequest(...)` (same `256 KiB` cap, `429` `Retry-After` + bounded `X-Rate-Limit-Reset` Unix-epoch-seconds fallback clamped to `[1, 3600]`, control-char checks, `token_type` validation, bounded `expires_in`).

#### 3.4 `OAuth2ClientCredentialsCoordinator` (New Class)

- **Package:** `io.github.agrosu.apilink.oauth.OAuth2ClientCredentialsCoordinator` (always-on `@Component`, zero DB).
- **Constructors & Determinism:** Provide an `@Autowired` production constructor (`Clock.systemUTC()`) and a package-private constructor accepting `Clock` (wired into Caffeine `.ticker(...)`) so unit tests run deterministically with zero sleeps or real network calls.
- **State:**
  - `Cache<String, CachedClientToken> tokenCache` backed by Caffeine (`maximumSize = 1_000`, `expireAfterAccess = Duration.ofHours(2)`). `CachedClientToken` (`accessToken`, `tokenType`, `expiresAt`, `version`) **must** override `toString()` to emit `accessToken=[REDACTED]`.
  - `ReentrantLock[] lockStripes` (size `64`, `tryLock(10, SECONDS)` — keyed by `serviceId` rather than `(ownerId, serviceId)`).
  - `Cache<String, ForceRefreshEpoch> forceRefreshEpochs` (30s cooldown against `401` token-endpoint storms, expiring after `2 × 30s`).
  - `AtomicLong epochGenerator` issuing monotonically increasing token versions (`OptionalLong.of(version)`) so `ToolInvocationPipeline`'s existing `READ`-only `401` retry-once (`forceRefreshIfVersionMatches`) works seamlessly.
- **Resolution Flow (`resolve(OwnerServiceKey key)`):**
  1. Lock-free read from `tokenCache.getIfPresent(serviceId)`. If present and `expiresAt > clock.instant().plusSeconds(refreshSkewSeconds)`, return `ResolvedCredential("Authorization", tokenType + " " + accessToken, OptionalLong.of(version))`.
  2. Otherwise acquire stripe lock (`tryLock(10, SECONDS)`; fail closed with `RATE_LIMITED` / `retryAfter = 5` on timeout or interrupt), re-check cache (single-flight), call `tokenClient.requestClientCredentialsToken(serviceId)`, cache new `CachedClientToken` with `epochGenerator.incrementAndGet()`, and return credential.
- **Force-Refresh State Machine (`forceRefreshIfVersionMatches(OwnerServiceKey key, long expectedVersion)`):**
  1. **Lock-free cooldown pre-check:** Check `forceRefreshEpochs.getIfPresent(serviceId)`. If present with `epoch.version() == expectedVersion` and `Duration.between(epoch.timestamp(), clock.instant()) < 30s`:
     - Inspect `tokenCache.getIfPresent(serviceId)`. If present with `version != expectedVersion`, return that already-refreshed credential.
     - Otherwise throw non-retryable `ApiLinkException.upstreamError("OAuth client-credentials force-refresh is in cooldown for service '" + serviceId + "'", false)`.
  2. **Single-flight under stripe lock:** Re-read `tokenCache.getIfPresent(serviceId)`.
     - If present with `version != expectedVersion` and fresh beyond skew, return it without calling the IdP.
     - Re-check `forceRefreshEpochs` cooldown under lock (same rule as step 1).
     - Call `tokenClient.requestClientCredentialsToken(serviceId)`, store under `newVersion = epochGenerator.incrementAndGet()`, record `forceRefreshEpochs.put(serviceId, new ForceRefreshEpoch(newVersion, clock.instant()))`, and return the new credential.
- **Error Mapping (`TokenExchangeException`):**
  - `isRateLimited()` → `ApiLinkException.rateLimited(..., retryAfter)` + `auditLogger.logOAuthRefreshFailed(key.ownerId(), serviceId, ex.errorCode(), false)`.
  - `isPermanentReauthRequired() || isPermanentClientConfigError()` (`invalid_client`, `unauthorized_client`, `invalid_scope`, `unsupported_grant_type`, `invalid_request`) → evict any stale entry (`tokenCache.invalidate(serviceId)`), emit `auditLogger.logOAuthRefreshFailed(key.ownerId(), serviceId, ex.errorCode(), false)` (`persistenceFailure = false`), and throw **non-retryable** `ApiLinkException.upstreamError("OAuth client-credentials authentication rejected (" + code + ")", false)` (do *not* return `REAUTH_REQUIRED` since there is no user consent flow to re-run).
  - Transient 5xx / IO / malformed JSON → emit `auditLogger.logOAuthRefreshFailed(key.ownerId(), serviceId, ex.errorCode(), false)` and throw retryable `ApiLinkException.upstreamError(..., true)`.
- **`CompositeCredentialProvider`:** Delegate `auth.isOAuth2ClientCredentials()` to `OAuth2ClientCredentialsCoordinator` in both `resolve(...)` and `forceRefreshIfVersionMatches(...)`.

---

### 4. Pillar 2: Operator Admin Lifecycle & Introspection APIs

#### 4.1 Security Filter Chain Update (`SecurityConfig`)

Widen `@Order(2)` matcher from `/admin/oauth/**` to `.securityMatcher("/admin", "/admin/**")` (matching `/mcp`'s `("/mcp", "/mcp/**")` pattern and renaming the bean `adminOAuthSecurityFilterChain` → `adminSecurityFilterChain`; still requiring `ROLE_ADMIN` via constant-time `BearerTokenAuthFilter`, stateless, `Cache-Control: no-store`, `INVALID_ADMIN_TOKEN` audit & metric). Existing `/admin/oauth/**` routes remain unchanged; when `apilink.oauth.enabled=false`, `/admin/oauth/**` passes auth and returns `404` (`Cache-Control: no-store`) since `OAuth2SetupController` is not registered. `@Order(3)` catch-all continues denying everything else (`403`).

#### 4.2 `GET /admin/services` (New `AdminServiceController`, Always-On)

- **Class:** `io.github.agrosu.apilink.admin.AdminServiceController` (`@RestController`, no DB condition).
- **Catalog Accessor & Secrets Hygiene:** Add `OpenApiConnector.listOperationsForService(String serviceId)` returning `List<OpenApiOperationSpec>` sorted deterministically by `toolName` ascending; `services[]` is sorted deterministically by `serviceId` ascending. Expose only non-sensitive metadata (`defaultHeaderNames` as sorted header *names* only—never values, secrets, or local filesystem paths).
- **PR Staging Note:** In Phase 2, `defaultHeaderNames` is empty, `hasResponseProjection` defaults to `false`, and `piiRedaction` reflects defaults until Phase 3 wires per-service overrides and `ResponseProjector`, so Phase 2 compiles and ships independently.
- **Response (`200 OK`, `Cache-Control: no-store`, `Referrer-Policy: no-referrer`):**
  ```json
  {
    "schemaVersion": 1,
    "oauthEnabled": false,
    "services": [
      {
        "serviceId": "inventory",
        "authType": "static-header",
        "baseUrl": "https://api.inventory.example.com",
        "allowedHosts": ["api.inventory.example.com"],
        "specSha256": "<64-char-hex>",
        "defaultHeaderNames": [],
        "connectTimeoutMs": 3000,
        "readTimeoutMs": 15000,
        "maxResponseReturnBytes": 24576,
        "rateLimit": {
          "readPerMinute": 60,
          "writePerMinute": 5,
          "writePerHour": 30
        },
        "piiRedaction": {
          "enabled": true,
          "extraFieldNamesCount": 0,
          "extraCustomPatternsCount": 0
        },
        "activeToolCount": 1,
        "tools": [
          {
            "toolName": "inventory__listStock",
            "actionType": "READ",
            "httpMethod": "GET",
            "pathTemplate": "/stock",
            "hasResponseProjection": false
          }
        ]
      }
    ]
  }
  ```

#### 4.3 `GET /admin/oauth/status` & `DELETE /admin/oauth/{serviceId}` (`OAuth2SetupController`, Conditional on `apilink.oauth.enabled=true`)

1. **`GET /admin/oauth/status`:**
   - Adds a dedicated ciphertext-free immutable projection `OAuthTokenStatusRecord` (`io.github.agrosu.apilink.oauth`) and `JdbcTokenVault.findAllTokenStatusesByOwner(String ownerId)` ordered by `service_id`.
   - The SQL projection selects **only** metadata columns (`owner_id`, `service_id`, `status`, `key_id`, `token_type`, `scopes`, `access_token_expires_at`, `refresh_token_expires_at`, `last_error_code`, `version`, `updated_at`) plus `(refresh_token_iv IS NOT NULL AND octet_length(refresh_token_iv) > 0 AND refresh_token_ct IS NOT NULL AND octet_length(refresh_token_ct) > 0) AS has_refresh_token` — **never** selecting `access_token_ct`, `access_token_iv`, `refresh_token_ct`, or `refresh_token_iv` from PostgreSQL.
   - Iterates all configured `oauth2-authorization-code` services (sorted by `serviceId` ascending, merging stored rows for `ownerId = "default"`). Orphaned DB rows whose `service_id` is no longer configured are omitted; `oauth2-client-credentials` and `static-header` services are surfaced in `GET /admin/services`, not here.
   - **Response (`200 OK`, `Cache-Control: no-store`, `Referrer-Policy: no-referrer`):**
     ```json
     {
       "ownerId": "default",
       "activeKeyId": "v1",
       "services": [
         {
           "serviceId": "shop",
           "status": "ACTIVE",
           "keyId": "v1",
           "needsKeyRotation": false,
           "hasRefreshToken": true,
           "tokenType": "Bearer",
           "scopes": "orders.read notes.write",
           "accessTokenExpiresAt": "2026-12-17T18:55:00Z",
           "refreshTokenExpiresAt": null,
           "lastErrorCode": null,
           "version": 1,
           "updatedAt": "2026-12-17T17:55:00Z"
         },
         {
           "serviceId": "crm",
           "status": "UNLINKED",
           "keyId": null,
           "needsKeyRotation": false,
           "hasRefreshToken": false,
           "tokenType": null,
           "scopes": null,
           "accessTokenExpiresAt": null,
           "refreshTokenExpiresAt": null,
           "lastErrorCode": null,
           "version": null,
           "updatedAt": null
         }
       ]
     }
     ```
2. **`DELETE /admin/oauth/{serviceId}`:**
   - **HTTP Error & Header Contract (all responses set `Cache-Control: no-store` and `Referrer-Policy: no-referrer`):**
     - Unknown `serviceId` → `404 Not Found`.
     - Service not configured for `oauth2-authorization-code` → `400 Bad Request`.
     - Stripe lock busy (`tryExecuteWithKeyLock` returns empty) → `503 Service Unavailable` with `Retry-After: 5`.
   - Executes under `tokenCoordinator.tryExecuteWithKeyLock(key, ...)`:
     - Adds `JdbcTokenVault.deleteTokenAndPendingFlows(OwnerServiceKey key)` in a single short `TransactionTemplate`:
       - `DELETE FROM oauth_tokens WHERE owner_id = :ownerId AND service_id = :serviceId`
       - `DELETE FROM oauth_pending_flows WHERE owner_id = :ownerId AND service_id = :serviceId`
     - Clears any cached `forceRefreshEpochs` entry for `key` via `tokenCoordinator.clearForceRefreshEpoch(key)`.
   - Propagates `X-Correlation-Id` (via shared `resolveCorrelationId` utility extracted from `McpRequestGuardFilter`, also wired across `start`, `rotate-keys`, and `status`) to `AuditLogger.logOAuthUnlinked(ownerId, serviceId, tokensDeleted, pendingFlowsDeleted, correlationId)` emitting `OAUTH_UNLINKED`.
   - **Idempotent `200 OK` Response** (returns `unlinked: false, tokensDeleted: 0, pendingFlowsDeleted: 0` if already unlinked; explicitly reports `upstreamRevoked: false` because ApiLink deletes local vault records without calling RFC 7009 upstream revocation):
     ```json
     {
       "serviceId": "shop",
       "ownerId": "default",
       "unlinked": true,
       "tokensDeleted": 1,
       "pendingFlowsDeleted": 0,
       "upstreamRevoked": false
     }
     ```
   - **Lock Consistency on Callback Upsert:** Wrap `tokenVault.upsertInitialToken(tokenRecord)` inside `OAuth2SetupController.handleOAuthCallback` under `tokenCoordinator.tryExecuteWithKeyLock(key, ...)` so re-linking and concurrent refreshes/unlinks serialize cleanly on rotating-refresh-token providers. *(An in-flight callback already past `consumePendingState` and awaiting the upstream IdP HTTP call can still complete after `DELETE`; documented in Risks & Mitigations.)*

---

### 5. Pillar 3: Standards-Based OpenAPI 3.x Engine, Response Shaping & Per-Service Governance

#### 5.1 Native JSON Parsing, Query Array `explode: false`, `429` Reset Fallback, `tool-name-aliases` & `+json` Bodies

- **Native `JsonMapper` Fast-Path for `.json` Specs (`OpenApiCatalogLoader`):** Detect JSON specs (`.json` extension or first non-whitespace/non-BOM byte `{`) and parse directly via Jackson 3 `JsonMapper` instead of SnakeYAML `YAMLMapper` (retaining `YAMLMapper` with alias and code-point limits for YAML), preventing heap spikes and slow startups on multi-megabyte JSON specs under `-Xmx512m`.
- **OpenAPI 3.x Query Parameter Serialization (`style` + `explode`):**
  - Extend `OpenApiParameterSpec` with `style` (default `"form"` for `query`) and `explode` (default `true` when `style == "form"`, `false` otherwise), parsed in `OpenApiCatalogLoader.collectParameters`. Fail startup closed on unsupported query `style` values (such as `deepObject`, `spaceDelimited`, `pipeDelimited`).
  - Pass `OpenApiOperationSpec` parameter metadata into `OpenApiConnector.buildTargetUri`:
    - When `explode == true`: serialize array elements as repeated `key=v1&key=v2` (existing behavior).
    - When `style == "form"` and `explode == false`: validate each scalar element via `validateQueryValue`, percent-encode each element **individually** via `encodeQueryComponent(item)`, and join with a **literal `,`** (never percent-encoding the delimiter as `%2C`, and omitting empty/all-null lists).
  - Enforce a hard maximum resolved URI length of **`8192` bytes** in `OpenApiConnector.buildTargetUri`, failing closed with `INVALID_ARGUMENTS` so large MCP payloads cannot trigger upstream `414 URI Too Long`.
- **Bounded `429` Rate-Limit Reset Fallback (`OpenApiConnector` & `OAuth2TokenClient`):**
  - Header precedence on HTTP `429`: RFC 9110 `Retry-After` (delta-seconds or HTTP-date) → `X-Rate-Limit-Reset` / `X-RateLimit-Reset` (strictly plausible Unix epoch seconds `>= 1_000_000_000L && <= 9_999_999_999L`, computing `resetEpoch - clock.instant().getEpochSecond()`) → fallback `60L`.
  - Clamp all parsed `retryAfterSeconds` values into `[1, 3600]` (defending against millisecond timestamps, negative/past values, or corrupt headers).
  - Distinguish gateway Bucket4j throttling from upstream `429` throttling in `RATE_LIMITED` messages and emit `retry_after_seconds` on `429` `TOOL_RESULT` audit events. Also broaden `upstreamRequestId` extraction in `OpenApiConnector` to check `X-Request-Id`, `X-Correlation-Id`, then `X-Transaction-Id`.
- **`operationId` Sanitization & `tool-name-aliases` (`ApiLinkProperties.ExposeConfig`):**
  Model `tool-name-aliases` as `List<ToolNameAlias>` (`record ToolNameAlias(String selector, String alias)`) rather than `Map<String, String>` so selectors containing `/`, `.`, `:`, `{`, `}`, or spaces bind cleanly in Spring Boot `@ConfigurationProperties` without requiring bracketed map-key escaping (`"[...]"`):
  ```yaml
  expose:
    operation-ids:
      - repos/get
      - issues/create
    tool-name-aliases:
      - selector: "repos/get"
        alias: "getRepo"            # optional explicit alias -> github__getRepo
    read-overrides: []
    enabled-write-tools:
      - github__issues_create       # matches sanitized or aliased compiled tool name
  ```
- **Catalog Compilation Rules (`OpenApiCatalogLoader` & `OpenApiConnector`):**
  1. Resolution precedence for tool suffix (resolved *before* matching `enabled-write-tools` and `read-overrides`):
     - Explicit `tool-name-aliases` entry matching `operationId` or `"METHOD /path"` — validated strictly against `^[a-zA-Z0-9_-]+$`, forbidding `__` inside the suffix, forbidding duplicate `selector` or `alias` entries in `ApiLinkConfigValidator`, enforcing full `(serviceId + "__" + alias).length() <= 64`, and failing closed if an alias is dangling or targets an un-opted `WRITE` / banned `DELETE` operation.
     - Otherwise `operationId` sanitized by replacing `[^a-zA-Z0-9_-]+` with `_` and stripping leading/trailing `_` (logging `INFO` when sanitization modified the raw `operationId`). If sanitization yields an empty string (e.g., `"///"`), fail startup closed with an actionable message recommending `tool-name-aliases`.
     - Otherwise fallback `<method>_<sanitized_path>` (existing behavior).
  2. **Pre-Filter Collision Detection:** Track every matched selector's compiled `<serviceId>__<suffix>` in `Map<String, String> seenToolNameToSelector` *before* skipping un-opted writes/deletes so collisions (e.g., `GET repos/get` and `POST repos.get` both sanitizing to `github__repos_get`) always fail startup closed with both conflicting selectors and a recommendation to use `tool-name-aliases`.
  3. Full tool name `<serviceId>__<suffix>` must still match `^[a-zA-Z0-9_-]{1,64}$`.
  4. **Vendor `+json` Request Bodies:** In `OpenApiCatalogLoader.compileRequestBody`, prefer `application/json`, then any `application/*+json` media type (e.g., `application/merge-patch+json`, `application/vnd.api+json`, `application/scim+json`), then `application/x-www-form-urlencoded`; in `OpenApiConnector.execute`, serialize `application/*+json` bodies via Jackson 3 and send the declared `Content-Type`.
  5. Clean up the stale `"hard-banned in v0.1"` message at `OpenApiCatalogLoader.java:540` to `"hard-banned and cannot be listed in enabled-write-tools or read-overrides"`.

#### 5.2 Per-Service Default Headers & Governance Overrides

Extend `ApiLinkProperties.ServiceConfig` with optional fields (all `null`/empty by default, inheriting `apilink.defaults.*`):

```yaml
apilink:
  services:
    github:
      # ...
      default-headers:                 # optional non-secret headers sent on every request
        Accept: application/vnd.github+json
        X-GitHub-Api-Version: "2022-11-28"
        User-Agent: ApiLink-GitHub/0.2
      max-response-return-bytes: 32768 # optional, bounded [16384, 32768] and <= defaults.max-response-read-bytes
      rate-limit:                      # optional; any omitted field inherits from apilink.defaults.rate-limit
        per-instance-read-per-minute: 120
        per-instance-write-per-minute: 10
        per-instance-write-per-hour: 60
      pii-redaction:                   # optional; strictly additive on top of apilink.defaults.pii-redaction
        extra-field-names: [taxId, bankAccount]
        extra-custom-re2j-patterns:
          customerCode: "CUST-[0-9]{8}"
```

*(Global field-name exemptions remain centralized in the single audited `apilink.defaults.pii-redaction.exclude-field-names` list so no service override can weaken global field-name PII redaction.)*

- **Shared Header Validation Policy & Precedence (`OpenApiConnector` & `ApiLinkConfigValidator`):**
  - Extract a single shared header policy (`OutboundHeaderPolicy` in `io.github.agrosu.apilink.http`) holding `HEADER_NAME_PATTERN` and `FORBIDDEN_HEADERS` — adding **`accept-encoding`** so neither `default-headers` nor runtime tool headers can request compressed upstream responses while auto-decompression is disabled.
  - Validate `service.default-headers` at boot against RFC 7230 token syntax, reject CRLF/control chars, reject `FORBIDDEN_HEADERS`, `x-forwarded-*`, `Authorization`, and `auth.header-name` (static-header), and redact all `default-headers` values in `ServiceConfig.toString()`, logs, and `/admin/services` (exposing header names only).
  - Apply safe built-in defaults (`Accept: application/json`, `User-Agent: ApiLink/0.2`) → overlay `service.default-headers` (case-insensitive deduplication so duplicates like `Accept`/`accept` are never sent) → overlay validated per-call operation `headers` (failing closed with `INVALID_ARGUMENTS` if a runtime caller attempts to override a configured `default-headers` key) → apply `credential` header last (never overridable).
- **Per-Service Bounds (`ApiLinkConfigValidator`, `Bucket4jRateLimiter`, `PiiRedactor`, `ToolInvocationPipeline`):**
  - Validate merged effective-limit checks (`effectiveRateLimit.perInstanceWritePerHour() >= effectiveRateLimit.perInstanceWritePerMinute()`), `service.maxResponseReturnBytes() <= defaults.maxResponseReadBytes()` within `[16384, 32768]`, non-blank `extra-field-names`, and valid RE2J compilation for `extra-custom-re2j-patterns`.
  - `Bucket4jRateLimiter`: resolve `service.effectiveRateLimit(defaults)` per `key.serviceId()`, retaining the single-`RateLimitProperties` constructor for unit-test compatibility.
  - `PiiRedactor`: pre-compile an immutable `Map<String, CompiledRedactionPolicy>` per configured service at construction time (sharing the default policy instance for services with no overrides), retain the `PiiRedactionProperties` constructor, and add `redact(String serviceId, JsonNode rootNode, String truncatedSourceField)` and `redactText(String serviceId, String text)`.
  - `ToolInvocationPipeline`: use `service.effectiveMaxResponseReturnBytes(defaults)`, pass `spec.serviceId()` to `PiiRedactor` on **both** `2xx` JSON responses and `buildSanitizedErrorSummary(String serviceId, int status, byte[] rawBody)` (upstream `4xx`/`5xx` JSON and text error bodies), and update the class Javadoc to reflect `Project -> Truncate -> Redact`.

#### 5.3 Nested Pagination Preservation, Cursor Defaults & Per-Tool Response Projections

- **Global Pagination Cursor Exclusions (Lockstep Update):**
  - Add `next_token`, `previous_token`, and `pagination_token` to **both** `ApiLinkProperties.PiiRedactionProperties.DEFAULT_EXCLUDE_FIELD_NAMES` and `src/main/resources/application.yaml` (because `application.yaml` explicitly enumerates `exclude-field-names` and overrides the Java constant).
  - Exempted field names skip only the field-name heuristic in `PiiRedactor`; RE2J value-pattern scanning (`email`, `phone`, `jwt`, `bearer`, custom patterns) always continues running on their string values.
- **Hierarchical Nested Pagination Preservation (`JsonTruncator`):**
  - Extend `JsonTruncator.extractBoundedScalarSiblings` to preserve bounded **depth-1 and depth-2 scalar-leaf sibling objects** (for example `meta: { next_token, previous_token, result_count }`) hierarchically inside `preservedFields` within the existing `MAX_PRESERVED_FIELDS_BYTES = 2048` cap (skipping nested arrays like `includes.users[]` and empty `{}`).
  - Preserve original parent object keys (never flatten to dotted keys) so `PiiRedactor` still inspects every parent and child field name inside `preservedFields`.
  - When truncation drops items from a page (`returnedCount < totalCount`), emit `"paginationNotice": "Items were truncated from this page; reduce your page-size query parameter instead of advancing upstream pagination cursors to avoid skipping omitted items."` on the truncated wrapper so agents do not silently drop items by following an upstream cursor past omitted elements.
- **Per-Tool Declarative Response Field Projections (`expose.response-projections`):**
  ```yaml
  expose:
    operation-ids: [listOrders, getOrder]
    response-projections:
      shop__listOrders:               # key matches compiled tool name (validated: no dangling keys!)
        include-fields:
          - items[].id
          - items[].status
          - items[].totalCents
          - items[].currency
          - totalCount
          - nextPageToken
      shop__getOrder:
        exclude-fields:
          - internalAuditLog
          - metadata.rawWebhookPayload
  ```
- **Path Grammar (Simple, Predictable, Bounded):**
  - Dot-separated object keys with optional `[]` array traversal marker on **non-leaf** segments only: e.g., `items[].id`, `customer.address.city`, `data[].tags`, `nextCursor`, or root-array paths `[].id`, `[].status`. (Trailing `[]` on leaf segments is disallowed so `data[].tags` unambiguously includes/excludes the entire `tags` field/array; keys containing `.` or bracket characters are intentionally unsupported.)
  - Pattern: `^(\[\]\.|[a-zA-Z0-9_$-]+(\[\])?\.)*[a-zA-Z0-9_$-]+$`, max depth `16`, max `64` paths per tool (rejecting bare `[]`, trailing `[]`, and malformed/empty segments at boot).
  - `include-fields` and `exclude-fields` are **mutually exclusive** per tool (non-empty one or the other; failing closed at boot if both or neither are set).
  - **Service-Local Ownership:** `OpenApiCatalogLoader` validates each service's `expose.response-projections` keys strictly against **that service's** active compiled tool names (`activeTools.keySet()`), rejecting cross-service or dangling keys at boot. `ResponseProjector` aggregates all services' validated configs into an immutable `Map<String, CompiledProjection>` keyed by `toolName`.
- **Runtime Execution & Edge-Case Semantics (`ResponseProjector` in `io.github.agrosu.apilink.gateway`):**
  - Runs on parsed `2xx` `JsonNode` **before** `JsonTruncator` and `PiiRedactor` (updating Step 6 of v0.1's pipeline to **Project → Truncate → Redact → Final Budget**), always constructing a fresh tree without mutating the parsed input `JsonNode`:
    1. `include-fields`: retains only matched paths while preserving array structure. Overlapping paths (e.g., `customer` and `customer.id`) collapse to the broader ancestor (`customer`). Matched empty arrays (both nested `"items": []` and root `[]` under `[].id`) are preserved as `[]`. Each object element inside a matched array is projected to `{}` if none of its selected child fields are present (preserving array cardinality). A root JSON primitive passes through only if `null`, otherwise yields `{}`.
    2. `exclude-fields`: clones the tree while omitting any node matching an excluded path (overlapping paths collapse to the broader ancestor). Matched empty arrays (nested or root) and JSON primitive roots pass through unchanged.
    3. Type mismatches (e.g., `items[].id` when `items` is an object or `null`, or `customer.id` when `customer` is a primitive) safely skip the non-matching branch without failing the request.
  - Enforces max recursion depth `64` and fails closed strictly with `ApiLinkException.redactionFailed(...)` (`REDACTION_FAILED`, `retryable = false`) on depth breaches or unexpected projection failures (matching `PiiRedactor`).
  - Never touches non-2xx error bodies (already sanitized separately), always feeds output into `JsonTruncator` → `PiiRedactor`, and records `response_projected` boolean on `TOOL_RESULT` audit events.

---

### 6. Pillar 4: Opt-In Fail-Closed Browser-MCP CORS & Bootless Dry-Run Validation

#### 6.1 Opt-In Fail-Closed CORS on `/mcp` (`McpCorsFilter`)

- **Boot-Time Origin Validation (`ApiLinkConfigValidator`):** Validate every entry in `apilink.security.allowed-mcp-origins`: must be an exact `scheme://host[:port]` origin (rejecting blank entries, `*`, `"null"`, trailing slashes, paths, queries, fragments, userinfo, and non-`https://` origins outside the `local` profile).
- **Default Off & Chain 1 Isolation:**
  - When `allowed-mcp-origins` is empty (default), CORS is completely disabled—zero `Access-Control-*` headers are emitted and `OPTIONS /mcp` fails closed.
  - Never register a global `CorsConfigurationSource` bean; CORS applies **strictly** to Chain 1 (`/mcp`, `/mcp/**`) and is **never** enabled on `/admin/**` or `/oauth/**`.
- **Dedicated Pre-Auth `McpCorsFilter` (Ordered Before `BearerTokenAuthFilter` on Chain 1):**
  - Instantiated directly inside `SecurityConfig.mcpSecurityFilterChain` (non-`@Component`, matching `McpRequestGuardFilter` / `McpAuditFilter`) so it preserves fail-closed duplicate-`Origin` header rejection and case-insensitive exact origin matching (avoiding Spring `DefaultCorsProcessor`'s single-`Origin` blind spot).
  - **Preflight (`OPTIONS` with `Origin` + `Access-Control-Request-Method`):**
    - Guarded by a bounded per-IP Caffeine/Bucket4j rate limiter (`120 req/min`, `maxEntries = 10_000`) so unauthenticated `OPTIONS` floods cannot saturate Tomcat's 32 threads or spam logs.
    - Rejects missing/duplicate/unlisted `Origin` (`403 DISALLOWED_MCP_ORIGIN`), disallowed requested method (`403 DISALLOWED_CORS_METHOD`), or disallowed requested header (`403 DISALLOWED_CORS_HEADER`), auditing via `AuditLogger.logAuthRejected` with those bounded reason constants registered in `KNOWN_AUTH_REJECTION_REASONS` (never tagging raw `Origin` values in Micrometer).
    - On valid preflight, returns `204 No Content` with `Access-Control-Allow-Origin: <matched-origin>`, `Access-Control-Allow-Methods: POST, OPTIONS`, `Access-Control-Allow-Headers: Authorization, Content-Type, Accept, Mcp-Protocol-Version, X-Correlation-Id`, `Access-Control-Expose-Headers: X-Correlation-Id`, `Access-Control-Max-Age: 600`, `Vary: Origin, Access-Control-Request-Method, Access-Control-Request-Headers`, and `Access-Control-Allow-Credentials` omitted (`false`).
  - **Actual Requests (`POST /mcp`):** For allowlisted `Origin` headers, attaches `Access-Control-Allow-Origin: <matched-origin>`, `Access-Control-Expose-Headers: X-Correlation-Id`, and `Vary: Origin` on the response *before* invoking the filter chain so browser clients can also read `401`/`403`/`413` error responses.
- **Security Threat Model Boundary:** Browser-direct `/mcp` with static bearer tokens is intended for local single-owner development or explicitly trusted internal origins (`http://127.0.0.1:<port>`, rejecting `file://` / `Origin: null`). Public multi-user web applications must front `/mcp` with a Backend-for-Frontend (BFF) proxy holding `APILINK_MCP_TOKEN`.

#### 6.2 Bootless Dry-Run Validation Mode (`--apilink.validate-only=true`)

- **Trigger:** CLI flag `--apilink.validate-only=true`, JVM property `-Dapilink.validate-only=true`, or environment variable `APILINK_VALIDATE_ONLY=true`.
- **Dedicated Minimal Validation Bootstrap (Zero WebMVC / Security / MCP / JDBC / Flyway Scan):**
  1. Do **not** boot the full `@SpringBootApplication` component graph under `WebApplicationType.NONE` (doing so fails on `SecurityConfig`'s `HttpSecurity`, conditional OAuth JDBC beans when `apilink.oauth.enabled=true`, and `McpToolRegistrationConfig`, and contaminates `stdout` with ECS startup logs).
  2. Instead, `ApiLinkApplication.main` detects validate-only mode before calling `SpringApplication.run(...)` and delegates to `ValidateOnlyRunner`, which boots a minimal `ValidateOnlyConfiguration` context via `SpringApplicationBuilder`:
     - `.web(WebApplicationType.NONE).bannerMode(Banner.Mode.OFF).logStartupInfo(false).registerShutdownHook(false).properties("logging.level.root=OFF", "spring.main.banner-mode=off", "spring.main.log-startup-info=false")` applied **before** `.run(args)` so `stdout` is never polluted by ECS startup logs or Spring FailureAnalyzers.
     - Imports only `@EnableConfigurationProperties(ApiLinkProperties.class)` (instantiating Jackson 3 `JsonMapper.builder().build()` directly inside `ValidateOnlyRunner` for schema compilation, reusing `ToolInvocationPipeline`'s shared Draft 2020-12 `Dialect`, and using `ApplicationContext` as `ResourceLoader`).
     - Keeps `@DefaultValue("false") Boolean validateOnly` on `ApiLinkProperties` so `ignoreUnknownFields = false` binds cleanly in both normal and validate-only runs.
     - Wraps `builder.run(args)` in `try/catch` so strict `@ConfigurationProperties` bind errors (e.g., unknown YAML keys) are printed cleanly to `stderr` with exit code `1` instead of dumping a Spring FailureAnalyzer banner to `stdout`.
     - Zero beans from `SecurityConfig`, `JdbcTokenVault`, `McpToolRegistrationConfig`, or `LocalMockUpstreamServer` are loaded.
  3. The validation runner executes in sequence, **aggregating all violations across every configured service** (instead of aborting on the first failing service, while keeping production startup fail-fast):
     1. `ApiLinkConfigValidator.validate()` (validating `apilink.*`, URLs, `allowed-hosts`, `allowed-mcp-origins`, bearer token rules, `default-headers`, per-service overrides, alias/projection syntax, and OAuth encryption keys when `oauth.enabled=true`).
     2. Per-service `OpenApiCatalogLoader` compilation (verifying every `spec-sha256`, local `$ref`, query `style`/`explode`, selectors, aliases, and `response-projections`).
     3. `PiiRedactor` policy compilation + `ResponseProjector` path-trie compilation.
     4. Draft 2020-12 JSON Schema compilation (`SchemaRegistry.getSchema(...)` matching `ToolInvocationPipeline`).
     5. When `apilink.oauth.enabled=true`, `AesGcmKeyRingTokenCipher` key-ring decoding check.
  4. Prints a concise, secret-free summary to `stdout` (`VALID` + per-service compiled tool list & counts) and exits `0`; on any violation, prints all collected errors to `stderr` and exits `1`.
  5. **CI Secret Placeholder Note:** Validate-only intentionally enforces the same startup invariants as production (including `>= 32`-char distinct bearer tokens outside `local` and valid 32-byte Base64 AES keys when `oauth.enabled=true`). CI pipelines should run with `--spring.profiles.active=local` or supply non-secret dummy placeholders via env vars.

--------------------------------------------------------------------------------

## Risks, Trade-offs & Mitigations

| Risk / Trade-off | Impact | v0.2 Mitigation & Accepted Boundary |
| :--- | :--- | :--- |
| **Browser-held static `APILINK_MCP_TOKEN`** | XSS or browser extensions in a web client could read the static runtime MCP token. | CORS on `/mcp` is opt-in (disabled by default), restricted to exact allowlisted origins, never enabled on `/admin/**` or `/oauth/**`, and scoped to local/trusted single-owner origins. Public multi-user web apps must front `/mcp` with a Backend-for-Frontend (BFF) proxy. |
| **Silent item skipping when following upstream pagination cursors after truncation** | When `JsonTruncator` slices a 50-item page to 12 items, upstream `meta.next_token` points to item 51, dropping items 13–50 if followed blindly. | Truncated wrappers emit an explicit `paginationNotice` advising the MCP client to reduce its page-size query parameter instead of advancing upstream pagination cursors. |
| **Strict config schema rollback (`ignoreUnknownFields = false`)** | Rolling back to a v0.1 binary against YAML containing new v0.2 keys fails startup closed. | Use expand-before-contract deploys: deploy the v0.2 binary first with v0.1-compatible YAML, then enable new keys; remove new keys before rolling back. |
| **Independent in-memory `oauth2-client-credentials` caches across replicas** | Each replica fetches its own access token on cold start or expiry, scaling IdP token-endpoint calls linearly with replica count. | Acceptable per RFC 6749 §4.4 (client-credentials tokens are stateless/non-rotating). Single-flight locking + 30s `401` cooldown prevent per-replica storms; shared caching can plug behind `CredentialProvider` in v0.3+. |
| **Upstream field renames under `include-fields` projection** | If an upstream API renames a projected field, `ResponseProjector` returns `{}` for the missing field rather than failing loudly. | Operators should test projections with `tools/call` during onboarding and prefer `exclude-fields` when upstream schemas evolve frequently. |
| **Per-service `Bucket4jRateLimiter` overrides remain per-instance** | Container restarts reset counters, and multi-replica deployments multiply effective throughput by replica count. | Explicitly named `per-instance-*` in config; distributed PostgreSQL/Valkey `RateLimiter` remains scoped for v0.3+. |
| **`DELETE /admin/oauth/{serviceId}` racing an in-flight browser callback** | A browser callback already past `consumePendingState` and awaiting the upstream IdP HTTP token exchange could complete after `DELETE` returns `200`. | `handleOAuthCallback` serializes `upsertInitialToken` under the per-key stripe lock and `DELETE` atomically removes `oauth_tokens` and unconsumed `oauth_pending_flows` rows. |

--------------------------------------------------------------------------------

## Alternatives Considered

### Alternative A: Persist `oauth2-client-credentials` Tokens in PostgreSQL (`oauth_tokens`)
*   **Pros:** Reuses `JdbcTokenVault` and shares access tokens across replicas.
*   **Cons:** Breaks the zero-DB invariant for M2M-only deployments and forces PostgreSQL + AES key-ring management for stateless, re-mintable short-lived access tokens.
*   **Reason for Rejection:** RFC 6749 §4.4 access tokens have no rotating refresh-token state; bounded in-memory Caffeine caching keeps M2M deployments database-free while preserving identical SSRF and `401` retry-once guarantees.

### Alternative B: Use Spring Security `DefaultCorsProcessor` (`http.cors(...)`) Directly on Chain 1
*   **Pros:** Fewer lines of filter code.
*   **Cons:** `DefaultCorsProcessor` calls `request.getHeader("Origin")` (silently ignoring duplicate `Origin` headers), matches origins case-sensitively, and writes bare plain-text `403` responses without calling `AuditLogger.logAuthRejected` or incrementing `apilink.auth.rejected`.
*   **Reason for Rejection:** A dedicated pre-auth `McpCorsFilter` on Chain 1 preserves fail-closed duplicate-origin rejection, exact bounded telemetry, and preflight rate limiting with zero global CORS leakage.

### Alternative C: Allow Per-Service `extra-exclude-field-names` in `ServicePiiRedactionOverride`
*   **Pros:** Lets a single service exempt a benign field without adding it globally.
*   **Cons:** Allows a misconfigured service to list global sensitive identifiers (`email`, `ssn`, `password`, `token`), silently disabling field-name PII redaction for that service.
*   **Reason for Rejection:** Violates fail-closed redaction invariants; benign field exemptions stay centralized in the single audited global `apilink.defaults.pii-redaction.exclude-field-names` list while per-service overrides remain strictly additive.

### Alternative D: Use JSONPath or JMESPath for `response-projections`
*   **Pros:** Rich filter expressions and computed projections.
*   **Cons:** Adds another third-party expression dependency (frequently pulling Jackson 2), introduces ReDoS/CPU-DoS expression surfaces on untrusted upstream JSON, and complicates startup validation.
*   **Reason for Rejection:** A bounded dot-path + `[]` compiled trie has zero extra dependencies, runs in linear time over native Jackson 3 `JsonNode`, and fails closed deterministically at boot.

### Alternative E: Boot Full `@SpringBootApplication` Under `WebApplicationType.NONE` for `--apilink.validate-only=true`
*   **Pros:** Avoids creating a dedicated `ValidateOnlyConfiguration`.
*   **Cons:** Crashes on `SecurityConfig`'s `HttpSecurity`, conditional OAuth JDBC beans when `apilink.oauth.enabled=true`, and `McpToolRegistrationConfig`, and contaminates `stdout` with ECS startup logs.
*   **Reason for Rejection:** A dedicated minimal `ValidateOnlyRunner` context validates every config, spec, schema, projection, RE2J, and AES invariant cleanly with zero web/DB beans and clean `stdout` output.

--------------------------------------------------------------------------------

## Detailed Implementation Plan (v0.2 Phases 1–4)

Execute in **4 small, independently verifiable PRs** on top of the merged Stage A hardening baseline. Run `./mvnw verify` after every phase.

> **Spring Boot 4.2 Constructor & Binding Compatibility Note:** When adding fields to `ApiLinkProperties`, `ServiceConfig`, and `ExposeConfig` records in Phases 3 and 4, annotate the canonical constructor with `@ConstructorBinding` if delegating convenience constructors are kept for test fixtures (verified with `ApplicationContextRunner` `@ConfigurationProperties` binding tests), or update affected test fixtures in the same PR. Preserve existing single-config constructors on `Bucket4jRateLimiter` and `PiiRedactor`.

### Phase 1 — `oauth2-client-credentials` (Zero-DB M2M OAuth 2.0) & Bounded `429` Reset Parsing
*   `src/main/java/org/arrowcast/apilink/config/ApiLinkProperties.java` *(Modify)*: Add `TYPE_OAUTH2_CLIENT_CREDENTIALS` and `isOAuth2ClientCredentials()`.
*   `src/main/java/org/arrowcast/apilink/config/ApiLinkConfigValidator.java` *(Modify)*: Validate `oauth2-client-credentials` without requiring `apilink.oauth.enabled=true`; forbid `client_auth_method: none` and mixed fields (`authorize-url`, `pkce-enabled`, `extra-authorize-params`, `header-name`, `header-prefix`, `value`).
*   `src/main/java/org/arrowcast/apilink/http/SharedHttpClientConfig.java` *(Modify)*: Build per-service `oauthClient` for both `oauth2-authorization-code` and `oauth2-client-credentials`.
*   `src/main/java/org/arrowcast/apilink/oauth/OAuth2TokenClient.java` *(Modify)*: Remove `@ConditionalOnProperty` (make always-on); reserve `"scope"` unconditionally in `RESERVED_FORM_KEYS`; add `requireClientCredentialsAuthConfig`, `isPermanentClientConfigError()`, `requestClientCredentialsToken(String serviceId)`, and bounded `Retry-After` → `X-Rate-Limit-Reset` / `X-RateLimit-Reset` Unix-epoch-seconds parsing clamped to `[1, 3600]`.
*   `src/main/java/org/arrowcast/apilink/oauth/OAuth2ClientCredentialsCoordinator.java` *(Create)*: Bounded Caffeine cache (`Clock` + `Ticker`, redacted `CachedClientToken.toString()`), 64-stripe locks, epoch-tracked `401` force-refresh + 30s cooldown, stale-token eviction on permanent 4xx, ECS audit logging (`persistenceFailure=false`).
*   `src/main/java/org/arrowcast/apilink/oauth/CompositeCredentialProvider.java` *(Modify)*: Route `oauth2-client-credentials` to `OAuth2ClientCredentialsCoordinator`.
*   **Tests:**
    *   `src/test/java/org/arrowcast/apilink/config/ApiLinkConfigValidatorTest.java` *(Modify)*: Valid/invalid `oauth2-client-credentials` configs (including `none` and `extra-authorize-params` rejection and `oauth.enabled=false` acceptance).
    *   `src/test/java/org/arrowcast/apilink/oauth/OAuth2TokenClientTest.java` *(Modify)*: `grant_type=client_credentials` form encoding, scopes, reserved `scope` filtering, `X-Rate-Limit-Reset` epoch parsing & `[1, 3600]` clamping (including ms-timestamp rejection), permanent 4xx vs transient error mapping.
    *   `src/test/java/org/arrowcast/apilink/oauth/OAuth2ClientCredentialsCoordinatorTest.java` *(Create)*: Deterministic `Clock`/ticker tests for cache hit, proactive skew refresh, single-flight concurrency, `401` version-skip & 30s cooldown, `429`, cache eviction on `invalid_client`/`invalid_scope`, and redacted `toString()`.
    *   `src/test/java/org/arrowcast/apilink/support/MockUpstreamServer.java` *(Modify)*: Support `grant_type=client_credentials` (omitting `refresh_token` per RFC 6749 §4.4.3).
    *   `src/test/java/org/arrowcast/apilink/ApiLinkContextLoadIT.java` & `src/test/java/org/arrowcast/apilink/mcp/McpEndToEndIT.java` *(Modify)*: Verify `oauth2-client-credentials` boots with `apilink.oauth.enabled=false` (zero JDBC beans) and executes end-to-end MCP tool calls with `401` retry-once on `READ`.

### Phase 2 — Operator Admin Lifecycle & Introspection APIs
*   `src/main/java/org/arrowcast/apilink/security/SecurityConfig.java` *(Modify)*: Widen `@Order(2)` matcher to `.securityMatcher("/admin", "/admin/**")` and rename bean to `adminSecurityFilterChain`.
*   `src/main/java/org/arrowcast/apilink/security/McpRequestGuardFilter.java` *(Modify)*: Expose shared `resolveCorrelationId(HttpServletRequest)` helper for reuse by admin endpoints.
*   `src/main/java/org/arrowcast/apilink/connector/openapi/OpenApiConnector.java` *(Modify)*: Add `listOperationsForService(String serviceId)` sorted by `toolName`.
*   `src/main/java/org/arrowcast/apilink/admin/AdminServiceController.java` *(Create)*: Always-on `GET /admin/services` (sorted by `serviceId` / `toolName`, `no-store`/`no-referrer`, zero secrets or raw filesystem paths, `hasResponseProjection: false` until Phase 3).
*   `src/main/java/org/arrowcast/apilink/oauth/OAuthTokenStatusRecord.java` *(Create)*: Immutable metadata-only token status record (zero ciphertext/IV fields).
*   `src/main/java/org/arrowcast/apilink/oauth/JdbcTokenVault.java` *(Modify)*: Add ciphertext-free `findAllTokenStatusesByOwner(String ownerId)` and transactional `deleteTokenAndPendingFlows(OwnerServiceKey key)`.
*   `src/main/java/org/arrowcast/apilink/oauth/OAuth2TokenCoordinator.java` *(Modify)*: Add package-private `clearForceRefreshEpoch(OwnerServiceKey key)`.
*   `src/main/java/org/arrowcast/apilink/oauth/OAuth2SetupController.java` *(Modify)*: Add `GET /admin/oauth/status`, idempotent `DELETE /admin/oauth/{serviceId}` (`503` + `Retry-After: 5` on lock contention, `"upstreamRevoked": false`), wrap `handleOAuthCallback`'s `upsertInitialToken` under `tryExecuteWithKeyLock`, and propagate `X-Correlation-Id`.
*   `src/main/java/org/arrowcast/apilink/gateway/AuditLogger.java` *(Modify)*: Add `EVENT_OAUTH_UNLINKED` and `logOAuthUnlinked(ownerId, serviceId, tokensDeleted, pendingFlowsDeleted, correlationId)`.
*   **Tests:**
    *   `src/test/java/org/arrowcast/apilink/security/SecurityConfigTest.java` *(Modify)*: Assert `/admin/services` rejects missing/MCP tokens (`401`) and accepts admin tokens (`200`); assert `/admin/oauth/status` returns `404` when `apilink.oauth.enabled=false`.
    *   `src/test/java/org/arrowcast/apilink/admin/AdminServiceControllerTest.java` *(Create)*: Verify deterministic ordering, response shape, `Cache-Control: no-store`, and zero secret/path leakage.
    *   `src/test/java/org/arrowcast/apilink/oauth/OAuth2SetupFlowIT.java` *(Modify)*: Verify `UNLINKED` → link → `ACTIVE` → `needsKeyRotation` → `DELETE /admin/oauth/{serviceId}` (including idempotent repeat `DELETE`, `"upstreamRevoked": false`, and `404`/`400`) → `UNLINKED` + `REAUTH_REQUIRED` on subsequent MCP call.

### Phase 3 — Standards-Based OpenAPI 3.x Engine, Response Shaping & Per-Service Governance
*   `src/main/java/org/arrowcast/apilink/http/OutboundHeaderPolicy.java` *(Create)*: Shared RFC 7230 `HEADER_NAME_PATTERN`, `containsIllegalHeaderValueChar`, and `FORBIDDEN_HEADERS` (adding `accept-encoding`).
*   `src/main/java/org/arrowcast/apilink/config/ApiLinkProperties.java` *(Modify)*:
    *   Add `next_token`, `previous_token`, `pagination_token` to `DEFAULT_EXCLUDE_FIELD_NAMES`.
    *   Add `defaultHeaders` (`Map<String, String>`, values redacted in `toString()`), `ServiceRateLimitOverride`, `ServicePiiRedactionOverride` (`extraFieldNames`, `extraCustomRe2jPatterns`), and `maxResponseReturnBytes` on `ServiceConfig` with `effective*` helpers.
    *   Add `toolNameAliases` (`List<ToolNameAlias>`) and `responseProjections` (`ResponseProjectionConfig`) on `ExposeConfig`.
*   `src/main/resources/application.yaml` *(Modify)*: Add `next_token`, `previous_token`, `pagination_token` to `apilink.defaults.pii-redaction.exclude-field-names` in lockstep with `ApiLinkProperties`.
*   `src/main/java/org/arrowcast/apilink/config/ApiLinkConfigValidator.java` *(Modify)*: Validate `default-headers` via `OutboundHeaderPolicy` (rejecting `accept-encoding`, `Authorization`, `auth.header-name`, CRLF), per-service overrides (merged `effectiveRateLimit` and `maxResponseReturnBytes <= maxResponseReadBytes`), `ToolNameAlias` syntax/uniqueness + full 64-char length, and projection path regex / mutual exclusivity.
*   `src/main/java/org/arrowcast/apilink/connector/openapi/OpenApiParameterSpec.java` *(Modify)*: Add `style` and `explode` fields.
*   `src/main/java/org/arrowcast/apilink/connector/openapi/OpenApiCatalogLoader.java` *(Modify)*: Native `JsonMapper` fast-path for `.json` specs; parse `style`/`explode` on query params (fail closed on unsupported styles); deterministic `operationId` sanitization, empty-sanitized failure, `List<ToolNameAlias>` resolution, pre-filter collision tracking, service-local `response-projections` ownership & dangling checks, `application/*+json` request bodies, and v0.1 message cleanup.
*   `src/main/java/org/arrowcast/apilink/connector/openapi/OpenApiConnector.java` *(Modify)*: Support `style=form, explode=false` per-item percent-encoded comma-joined query arrays + `8192`-byte max URI length; reuse `OutboundHeaderPolicy`; apply `Accept`/`User-Agent` → `service.default-headers` → per-call headers (case-insensitively deduplicated, rejecting default-header overrides) → `credential`; support `application/*+json` request bodies; add bounded `X-Rate-Limit-Reset` / `X-RateLimit-Reset` `429` fallback and `X-Transaction-Id` fallback for `upstreamRequestId`.
*   `src/main/java/org/arrowcast/apilink/gateway/JsonTruncator.java` *(Modify)*: Preserve depth-1/depth-2 bounded scalar-leaf sibling objects hierarchically inside `preservedFields` (within `2048`-byte cap) and emit `paginationNotice` when `returnedCount < totalCount`.
*   `src/main/java/org/arrowcast/apilink/gateway/ResponseProjector.java` *(Create)*: Immutable compiled path trie (`Map<String, CompiledProjection>` keyed by `toolName`) for `include-fields` / `exclude-fields` with max depth `64` (`REDACTION_FAILED` on breach).
*   `src/main/java/org/arrowcast/apilink/gateway/Bucket4jRateLimiter.java` *(Modify)*: Resolve per-service `effectiveRateLimit` when instantiating buckets (retaining single-config constructor).
*   `src/main/java/org/arrowcast/apilink/gateway/PiiRedactor.java` *(Modify)*: Pre-compile per-service additive redaction policies at boot (retaining `PiiRedactionProperties` constructor); add service-scoped `redact` / `redactText` overloads.
*   `src/main/java/org/arrowcast/apilink/gateway/ToolInvocationPipeline.java` & `AuditLogger.java` *(Modify)*: Execute `ResponseProjector` before `JsonTruncator` → `PiiRedactor`; apply per-service `maxResponseReturnBytes` and `PiiRedactor` across both `2xx` responses and `buildSanitizedErrorSummary(serviceId, ...)`; distinguish gateway vs upstream `RATE_LIMITED` messages; log `response_projected` and `retry_after_seconds` on `TOOL_RESULT`; share Draft 2020-12 `Dialect` constant; update class Javadoc.
*   `src/main/java/org/arrowcast/apilink/admin/AdminServiceController.java` *(Modify)*: Wire live `defaultHeaderNames`, `hasResponseProjection`, and per-service `piiRedaction` summary counts.
*   **Tests:**
    *   `src/test/java/org/arrowcast/apilink/connector/openapi/OpenApiCatalogLoaderTest.java` *(Modify)*: `.json` `JsonMapper` parsing under `-Xmx512m`, `style`/`explode` parsing + unsupported-style rejection, sanitized `repos/get` & `v1.customers.list`, empty sanitized ID rejection, `List<ToolNameAlias>` binding/resolution, pre-filter collision detection, service-local projection ownership & dangling rejection, and `application/merge-patch+json` / `application/vnd.api+json` request bodies.
    *   `src/test/java/org/arrowcast/apilink/connector/openapi/OpenApiConnectorTest.java` *(Modify)*: `explode=false` comma-joined query encoding (without `%2C`, per-item encoding, empty list omission), `8192`-byte URI cap, `X-Rate-Limit-Reset` epoch fallback, default `Accept`/`User-Agent`, `service.default-headers` deduplication & override rejection, `application/*+json` body serialization.
    *   `src/test/java/org/arrowcast/apilink/gateway/ResponseProjectorTest.java` *(Create)*: `include-fields`, `exclude-fields`, root array `[].field`, empty nested & root arrays, overlapping paths, type mismatches, primitive roots, depth-64 `REDACTION_FAILED`, and pipeline ordering (`Projector -> Truncator -> Redactor`).
    *   `src/test/java/org/arrowcast/apilink/gateway/PiiRedactorAndTruncatorTest.java` *(Modify)*: `next_token`/`previous_token` preservation (while still redacting embedded JWT/email values), hierarchical depth-1/2 `preservedFields` (`meta.next_token`) + `paginationNotice`, per-service rate limits, per-service `max-response-return-bytes`, and per-service additive PII redaction on both `2xx` JSON and `4xx`/`5xx` upstream error bodies.
    *   `src/test/java/org/arrowcast/apilink/config/ApiLinkConfigValidatorTest.java` *(Modify)*: `default-headers` forbidden-header (`accept-encoding`, `Authorization`, CRLF) rejection, duplicate `ToolNameAlias` rejection, merged per-service rate-limit bounds, `extra-field-names` / RE2J validation, and `ApplicationContextRunner` binding verification.

### Phase 4 — Opt-In Browser-MCP CORS, Bootless Dry-Run Validation, Docs & v0.2.0 Release Prep
*   `src/main/java/org/arrowcast/apilink/config/ApiLinkProperties.java` *(Modify)*: Add `@DefaultValue("false") Boolean validateOnly` (top-level `apilink.validate-only`).
*   `src/main/java/org/arrowcast/apilink/config/ApiLinkConfigValidator.java` *(Modify)*: Validate `apilink.security.allowed-mcp-origins` (exact `scheme://host[:port]`, no `*`, no `"null"`, no path/query/trailing slash, `https://` outside `local`).
*   `src/main/java/org/arrowcast/apilink/security/McpCorsFilter.java` *(Create)*: Dedicated pre-auth CORS/Origin filter on Chain 1 (exact case-insensitive origin match, duplicate-`Origin` fail-closed, bounded per-IP preflight rate limit, `204` preflight response, `Access-Control-Allow-Origin`/`Vary` on `POST` and `401`/`403`/`413`, `AuditLogger` rejection telemetry).
*   `src/main/java/org/arrowcast/apilink/security/SecurityConfig.java` & `AuditLogger.java` *(Modify)*: Wire `McpCorsFilter` before `BearerTokenAuthFilter` on Chain 1 (zero CORS on `/admin/**` or `/oauth/**`); register `DISALLOWED_CORS_METHOD` and `DISALLOWED_CORS_HEADER` in `KNOWN_AUTH_REJECTION_REASONS`.
*   `src/main/java/org/arrowcast/apilink/config/ValidateOnlyRunner.java` *(Create)*: Dedicated minimal `ValidateOnlyConfiguration` + runner (pre-boot `logging.level.root=OFF`, local `JsonMapper`, shared Draft 2020-12 `Dialect`, `try/catch` around `SpringApplicationBuilder.run(args)` for strict bind failures) executing `ApiLinkConfigValidator`, multi-service error-aggregating OpenAPI compilation, `PiiRedactor`, `ResponseProjector`, JSON Schema compilation, and conditional `AesGcmKeyRingTokenCipher` checks with clean `stdout` output and `0`/`1` exit status.
*   `src/main/java/org/arrowcast/apilink/ApiLinkApplication.java` *(Modify)*: Detect `--apilink.validate-only=true` / `-Dapilink.validate-only=true` / `APILINK_VALIDATE_ONLY=true` before normal boot and delegate to `ValidateOnlyRunner` (zero WebMVC/Security/MCP/JDBC/Flyway/mock-server beans).
*   `README.md`, `AGENTS.md`, `docs/local-quickstart.md`, `skills/api-link/SKILL.md` *(Modify)*: Document `oauth2-client-credentials`, `/admin/services`, `/admin/oauth/status`, `DELETE /admin/oauth/{serviceId}`, `default-headers`, `explode: false`, nested pagination, `X-Rate-Limit-Reset`, opt-in `/mcp` CORS (including local loopback vs production BFF guidance), per-service overrides, `tool-name-aliases`, `response-projections`, `--apilink.validate-only=true`, update `README.md` status banner once Stage B ships, and align Pre-PR checklist doc links with `apilink-v0.2.md`. *(Note: keep any external real-world browser/API validation harness strictly outside `src/main/` and the packaged JAR.)*
*   **Tests:**
    *   `src/test/java/org/arrowcast/apilink/security/SecurityConfigTest.java` & `src/test/java/org/arrowcast/apilink/mcp/McpEndToEndIT.java` *(Modify)*: Verify empty `allowed-mcp-origins` disables CORS completely; allowlisted `OPTIONS /mcp` returns `204` without auth and with exact `Vary`/`Access-Control-*` headers; duplicate/unlisted origins and disallowed methods/headers return `403` + `apilink.auth.rejected` metric; `POST /mcp` (`200` and `401`) includes `Access-Control-Allow-Origin` for allowlisted origins; `/admin/**` emits zero CORS headers.
    *   `src/test/java/org/arrowcast/apilink/config/ValidateOnlyModeTest.java` *(Create)*: Verify `ValidateOnlyRunner` succeeds without DB/web ports for valid configs (including `apilink.oauth.enabled=true`), catches strict unknown-property bind errors cleanly to `stderr`, aggregates errors across multiple services, keeps `stdout` free of ECS startup logs, and exits non-zero on SHA-256 mismatch or invalid config.

--------------------------------------------------------------------------------

## Verification Gate for v0.2.0 Release

```bash
# 1. Full unit + Testcontainers integration tests with deprecation warnings surfaced
./mvnw verify -Dmaven.compiler.showDeprecation=true

# 2. Memory-capped compaction, projection & RE2J redaction check
./mvnw test -Dtest='OpenApiCatalogLoaderTest,ResponseProjectorTest,PiiRedactorAndTruncatorTest' -DargLine='-Xmx512m'

# 3. Bootless dry-run validation smoke test (zero DB, zero bound ports)
./mvnw -DskipTests clean package
java -jar target/api-link-0.2.0-SNAPSHOT.jar --spring.profiles.active=local --apilink.validate-only=true

# 4. Container build sanity check
docker build -t apilink:0.2.0-dev .
```
