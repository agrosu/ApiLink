# ApiLink v0.1 — Vendor-Agnostic Stateful OAuth 2.0 & OpenAPI 3.x MCP Security Gateway

*   **Author:** ag
*   **Status:** Implemented (v0.1 — Phases 0–6 Verified)
*   **Date:** 2026-11-29

--------------------------------------------------------------------------------

## Overview

**ApiLink** (Maven coordinates `io.github.agrosu:api-link`, Java root package `io.github.agrosu.apilink`, configuration prefix `apilink.*`) is a self-hosted **Model Context Protocol (MCP) Proxy and Security Gateway** built on Java 21, Spring Boot 4.2.0 WebMVC, and Maven, targeting AWS ECS with optional PostgreSQL (RDS).

ApiLink sits between external **MCP clients** (such as a separate Chat/Agent application, Claude Desktop, or future operational agents) and private OpenAPI 3.x business services. It lets a single business owner declaratively expose allowlisted API operations as MCP tools over stateless HTTP (`/mcp`) while keeping upstream credentials—including rotating OAuth 2.0 refresh tokens—isolated inside ApiLink. ApiLink ships **zero vendor-specific integrations** in v0.1; it focuses strictly on a generic SHA-256-pinned OpenAPI 3.x connector parsed natively with Jackson 3, a conditional PostgreSQL OAuth 2.0 Token Vault (activated only when an OAuth 2.0 service is configured), a unified static-header credential mode, and fail-closed security guardrails. Non-OpenAPI vendor connectors and human approval queues are deferred to v0.2.

## The Problem

Connecting an MCP client to private business APIs (commerce, bookkeeping, ERP, or internal REST services) forces a direct conflict between usability and operational safety:

1. **Credential Exposure and Broken OAuth 2.0 Lifecycles:** Passing static API keys into an MCP client risks leaking secrets via prompts or client logs, while stateless OpenAPI-to-MCP wrappers fail within 1–2 hours on OAuth 2.0 providers whose access tokens expire and whose refresh tokens rotate on every use.
2. **Unbounded Tool Surface and Context Bloat:** Exposing an entire OpenAPI specification floods `tools/list` with dozens or hundreds of operations (consuming thousands of input tokens per turn on large enterprise specs), degrades tool selection, and lets oversized JSON responses exceed context windows or container heap memory.
3. **Uncontrolled Mutations and Indirect Prompt Injection:** Allowing arbitrary `POST`/`PUT`/`PATCH`/`DELETE` calls exposes private business data to unintended writes or deletions triggered by model errors, retry loops, or untrusted text inside upstream API responses (such as customer order notes or invoice memos).
4. **PII Leakage, SSRF, and Blind Operations:** Raw upstream responses leak emails, phone numbers, and tokens into LLM transcripts and CloudWatch logs. Following upstream redirects or allowing arbitrary target hosts from AWS ECS exposes internal VPC hosts and ECS Task Metadata (`169.254.170.2`), while missing structured audit logs prevent reliable post-incident reconstruction of tool calls.

**Proposed Solution:** Deploy ApiLink as a dedicated, single-owner MCP security gateway on bounded Tomcat platform threads. External MCP clients hold their own LLM keys and call only ApiLink's authenticated `/mcp` endpoint. ApiLink parses SHA-256-pinned OpenAPI 3.x YAML/JSON files directly with Spring Boot 4.2's native Jackson 3 at startup, exposes only explicitly allowlisted operations as compacted MCP tools (read-only by default, `DELETE`/destructive operations hard-banned, opt-in `WRITE` tools strictly minute- and hourly-budgeted with transport retries disabled), activates its encrypted PostgreSQL OAuth 2.0 Token Vault conditionally when OAuth 2.0 services are configured, enforces host-allowlisted and DNS-pinned SSRF protection, bounds and structurally truncates responses before redacting PII with Google RE2J, and emits single-line ECS structured JSON audit logs to `stdout`.

## Goals

*   **Canonical Project Identity:** Migrate the existing `Open_Link` (`com.example.open_link`) scaffold to **ApiLink** (Maven coordinates `io.github.agrosu:api-link`, Java package `io.github.agrosu.apilink`, `apilink.*` config, and aligned repository documentation and project skill).
*   **Vendor-Agnostic OpenAPI 3.x Tool Exposure (Pure Jackson 3):** Load SHA-256-pinned local OpenAPI 3.0.x/3.1.x specs at startup using Jackson 3 YAML/JSON (`tools.jackson.dataformat:jackson-dataformat-yaml`), filter operations via explicit `operation-ids` allowlists before `$ref` resolution, compact schemas, and expose deterministic `<service>__<tool>` MCP tools over stateless `/mcp` with zero vendor-specific Java code and zero Jackson 2 dependencies.
*   **Conditional Stateful OAuth 2.0 Token Vault & Static-Header Auth:** Activate PostgreSQL, Flyway, and the AES-256-GCM key-ring Token Vault only when `apilink.oauth.enabled=true` (letting static-only deployments boot with zero database or encryption keys). Support two auth strategies in v0.1: `oauth2-authorization-code` (headless-initiated one-time-ticket browser linking `/admin/oauth/{serviceId}/start` → `/oauth/launch/{ticket}` → `/oauth/{serviceId}/callback`, zero login UI, single-flight non-blocking token refresh) and `static-header` (unified 3-field schema covering Bearer, API key, and Basic headers).
*   **Fail-Closed Security Guardrails:**
    *   Enforce separate constant-time inbound bearer authentication on `/mcp/**` (runtime, all HTTP methods) and `/admin/oauth/**` (admin), isolate `/actuator/prometheus` and health probes on a separate internal management port (`8081`), and terminate unmatched public routes with `.anyRequest().denyAll()`.
    *   Default strictly to read-only (`READ`) tools, hard-ban `DESTRUCTIVE` (`DELETE`) operations at boot, and gate opt-in `WRITE` tools with explicit `enabled-write-tools` allowlists, strict per-minute + hourly write budgets, disabled HTTP retries (including zero `401` auto-retries on writes), and pre/post audit logs.
    *   Block SSRF across both OpenAPI and OAuth 2.0 token calls via pre-dispatch per-service `allowed-hosts` checks, stateless DNS-pinned IPv4/IPv6 validation, disabled automatic redirects, and disabled automatic content decompression (blocking decompression bombs).
    *   Bound upstream reads (1 MB stream cap), structurally truncate responses to `max-response-return-bytes` (default 24 KB), and redact PII on surviving response content, upstream error bodies, and logs using field-name matching plus Google RE2J (never rewriting outbound request payloads).
*   **ECS-Ready Operability & Self-Contained Local Verification:** Ship single-line ECS JSON audit logs, Micrometer dot-notation metrics, built-in Actuator liveness/readiness probes, graceful shutdown, and a Docker Compose PostgreSQL + local-profile mock OAuth 2.0/OpenAPI server smoke test verifying CUJ 1, CUJ 2, and CUJ 3 end to end.
*   **Focused Extension Boundaries:** Keep core polymorphic boundaries behind three v0.1 interfaces (`TokenCipher`, `CredentialProvider`, `RateLimiter`) and retain `owner_id` (`"default"` in v0.1) in the SQL schema so v0.2 vendor connectors, AWS KMS encryption, distributed rate limits, multi-tenancy, and human approval queues plug in without schema rewrites.

## Non-Goals

*   **No Vendor-Specific Integrations in v0.1:** Shopify Admin GraphQL, QuickBooks Online's custom `/query` dialect, Amazon SP-API async report workflows, and dynamic post-auth tenant/base-URL discovery (`instance_url`, `cloudid`, `realmId`) are out of scope for v0.1.
*   **No Chat API, Memory, or LLM Keys:** ApiLink does not host a Chat UI/API, store conversation transcripts, call LLMs directly, or accept `openlink.llm.*` / `apilink.llm.*` configuration; those belong in the separate upstream Chat/Agent application.
*   **No Multi-Tenant Customer Isolation in v0.1:** v0.1 serves a single business owner (`ownerId = "default"`). Signed JWT claim extraction and server-side tenant parameter stripping/injection are deferred to v0.2+.
*   **No `DESTRUCTIVE` Operations or Human Approval UI in v0.1:** `DELETE` and destructive operations are hard-banned at startup; database-backed approval queues and review UIs (and `ApprovalGate` SPI abstractions) are deferred to v0.2.
*   **No `oauth2-client-credentials`, Private-VPC `/exchange`, `field-projections`, or `max-page-limit` in v0.1:** Deferred to v0.2 to keep v0.1 surface area minimal and fail-closed.
*   **No Virtual Threads, Multi-Task ECS Scaling, External Rate-Limit Store, or AWS KMS SDK in v0.1:** v0.1 runs a single ECS task (`maximumPercent=100, minimumHealthyPercent=0`) on bounded Tomcat platform threads with in-memory Bucket4j limits and an env/Secrets-Manager AES key ring.
*   **No Remote Spec Fetching or Outbound Request Redaction:** ApiLink will not fetch remote `http://`/`https://` OpenAPI specs at boot, and will never overwrite outbound request parameters with `[REDACTED]`.

## Critical User Journeys (CUJs)

### CUJ 1: Owner Links an OAuth 2.0 OpenAPI Service Without a Login UI

*   **Given:** ApiLink is running with `apilink.oauth.enabled=true`, PostgreSQL, separate runtime and admin bearer tokens, a configured HTTPS `apilink.oauth.public-base-url`, and a service `shop` configured in `application.yaml` with a SHA-256-pinned OpenAPI 3.x spec, explicit `operation-ids` allowlist, and `auth.type: oauth2-authorization-code`.
*   **When:** The owner sends an authenticated `POST /admin/oauth/shop/start` request via `curl`, opens the returned single-use `GET /oauth/launch/{ticket}` URL in a browser, completes consent at the upstream IdP, and is redirected back to `GET /oauth/shop/callback?code=...&state=...`.
*   **Then:** ApiLink validates the single-use DB `state` and `HttpOnly; Secure; SameSite=Lax; Path=/oauth/shop/callback` browser-binding cookie, exchanges the authorization code + PKCE verifier over the SSRF-hardened OAuth Apache HttpClient 5 pool, stores the AES-256-GCM-encrypted access and refresh tokens in PostgreSQL with `status = ACTIVE`, emits an `OAUTH_LINK_COMPLETED` audit event with zero query-string secrets in logs, and returns a static HTML confirmation page with `Cache-Control: no-store` and `Referrer-Policy: no-referrer`.

### CUJ 2: External MCP Client Discovers and Runs a Read-Only Tool With Automatic Token Refresh & PII Redaction

*   **Given:** The `shop` service is linked with an expiring OAuth 2.0 access token, and an external MCP client holds the runtime MCP bearer token.
*   **When:** The MCP client sends `tools/list` and then `tools/call` for `shop__listOrders` to `POST /mcp` (including concurrent requests right as the access token enters its refresh skew window).
*   **Then:** `tools/list` returns only the explicitly allowlisted active tools with compacted schemas (omitting disabled writes and banned deletes). On `tools/call`, concurrent threads coalesce behind a single bounded per-service refresh (zero DB connections held during the upstream IdP HTTP call), ApiLink reads the upstream response under the 1 MB stream cap (with auto-decompression disabled), structurally truncates compact JSON within `max-response-return-bytes` (default 24 KB), redacts configured PII fields/patterns on the surviving JSON tree, returns a valid MCP tool result, and emits a single-line ECS JSON `TOOL_RESULT` audit event to `stdout`.

### CUJ 3: Fail-Closed Rejection on Banned Deletes, Unexposed Tools, Rate Limits, or Broken Refresh Tokens

*   **Given:** The `shop` service has `shop__createOrderNote` enabled in `enabled-write-tools` (with per-minute + hourly write budgets), `shop__updatePrice` omitted from `enabled-write-tools`, and `shop__deleteOrder` (`DELETE`) present in the OpenAPI spec.
*   **When:**
    1. ApiLink starts with `shop__deleteOrder` listed in `enabled-write-tools` or `read-overrides`.
    2. While running with valid config, an MCP client calls unexposed `shop__updatePrice`, exceeds the write budget on `shop__createOrderNote`, or calls any tool after the upstream IdP rejects a token refresh with `invalid_grant`.
*   **Then:**
    1. Startup fails closed with an explicit boot validation error banning `DESTRUCTIVE` tools in v0.1.
    2. Unexposed `shop__updatePrice` is absent from `tools/list`, rejected at the MCP dispatch boundary as an unknown tool, and recorded by the `/mcp` audit filter as `TOOL_DENIED`; write-budget breaches return `RATE_LIMITED` with `retryAfterSeconds` signaling the MCP client not to retry immediately; `invalid_grant` flips the vault row to `REAUTH_REQUIRED`, halts further IdP calls, increments `apilink.oauth.reauth.required`, and returns `REAUTH_REQUIRED` instructing the owner to re-link the service. Every executed `WRITE` tool emits `TOOL_ATTEMPT` before HTTP dispatch and `TOOL_RESULT` afterward.

--------------------------------------------------------------------------------

## Technical Plan (Architecture)

### 1. System Architecture & Runtime Topology

ApiLink runs as a single Java 21 / Spring Boot 4.2.0 WebMVC container on bounded Tomcat platform threads, deployed as a single-active-writer ECS Fargate task (`maximumPercent=100, minimumHealthyPercent=0`) behind an AWS Application Load Balancer (ALB). Public traffic enters port `8080`, while Actuator liveness/readiness probes and Prometheus metrics are isolated on an internal-only management port (`8081`). PostgreSQL (RDS in ECS, Docker Compose locally) is activated conditionally only when `apilink.oauth.enabled=true`.

```mermaid
flowchart LR
    Client["External MCP Client (Chat/Agent App, Claude Desktop)"]
    Owner["Business Owner (CLI + Browser)"]
    Prom["ECS Health & Prometheus Scraper (VPC Internal :8081)"]

    subgraph ApiLink["ApiLink Container (Java 21 / Spring Boot 4.2 WebMVC)"]
        SecMCP["Chain 1 (:8080 /mcp/**): Runtime Bearer + Body/Origin Guard + McpAuditFilter"]
        SecAdmin["Chain 2 (:8080 /admin/oauth/**): Admin Bearer"]
        SecPub["Chain 3 (:8080): /oauth/launch & /oauth/{serviceId}/callback -> denyAll()"]
        Act["Management Port (:8081): /actuator/health/** & /actuator/prometheus"]

        MCP["Stateless MCP Adapter (Spring AI 2.1 WebMVC)"]
        Catalog["OpenAPI 3.x Compiler & Connector (Native Jackson 3)"]
        Pipe["ToolInvocationPipeline (Policy -> Validate -> RateLimit -> Execute -> Truncate -> Redact -> Audit)"]
        OAuth["Conditional OAuth 2.0 Vault & Coordinator (apilink.oauth.enabled=true)"]
        Cipher["TokenCipher SPI (AES-256-GCM Key Ring)"]
        HttpOAuth["OAuth HttpClient 5 Pool (Stateless IP SSRF Resolver)"]
        HttpApi["OpenAPI HttpClient 5 Pool (Stateless IP SSRF Resolver)"]
        Audit["ECS Structured JSON Audit Logger & Micrometer Metrics"]
    end

    PG[("PostgreSQL (Optional): oauth_tokens, oauth_pending_flows")]
    IdP["Upstream OAuth 2.0 IdP (authorize-url / token-url)"]
    API["Upstream OpenAPI 3.x Service"]

    Client -->|"/mcp/**"| SecMCP --> MCP
    MCP -->|"tools/list"| Catalog
    MCP -->|"tools/call"| Pipe
    Owner -->|"POST /admin/oauth/{serviceId}/start"| SecAdmin --> OAuth
    Owner -->|"Browser Launch & Callback"| SecPub --> OAuth
    Prom --> Act
    Pipe --> Catalog
    Pipe --> OAuth
    Pipe --> Audit
    OAuth -->|"encrypt / decrypt"| Cipher
    OAuth -->|"JdbcClient"| PG
    OAuth --> HttpOAuth --> IdP
    Catalog --> HttpApi --> API
```

### 2. Core Module & SPI Boundaries

All code lives under `io.github.agrosu.apilink`. Core packages communicate through immutable Java records and three focused SPI interfaces—never leaking Swagger/Jackson 2 types or raw HTTP client details across boundaries:

| Package | Responsibility & Key Types |
| :--- | :--- |
| `io.github.agrosu.apilink.spi` | Focused v0.1 SPIs and shared domain contracts: `OwnerServiceKey(ownerId, serviceId)`, `ExecutionContext(ownerId, actorType, actorId, correlationId, mcpRequestId, apilinkRequestId)`, `ActionType` (`READ`, `WRITE`, `DESTRUCTIVE`, `UNKNOWN`), `ToolDefinition`, `ToolCall`, `ToolExecutionOutput`, `ApiLinkException` (`ErrorCode`), `TokenCipher` (`EncryptedPayload`), `CredentialProvider` (`ResolvedCredential` carrying optional `tokenVersion` + `forceRefreshIfVersionMatches`), and `RateLimiter` (`RateLimitDecision`). |
| `io.github.agrosu.apilink.config` | `@Validated @ConfigurationProperties(prefix = "apilink", ignoreUnknownFields = false)` immutable records (`ApiLinkProperties`), `ApiLinkConfigValidator` (fail-closed startup configuration checks), `OAuthAutoConfigurationImportFilter` (excludes Boot 4.2 JDBC/Flyway auto-configurations when `apilink.oauth.enabled=false`), and `OAuthReadinessEnvironmentPostProcessor` (appends `,db` to readiness group when `apilink.oauth.enabled=true`). |
| `io.github.agrosu.apilink.http` | Stateless `SsrfIpValidator`, stateless `SsrfValidatingDnsResolver` (IP-only validation at socket connect), `AllowedHostsInterceptor` (per-service pre-dispatch host verification), `SharedHttpClientConfig` (two dedicated Apache HttpClient 5 pools: OAuth 2.0 vs OpenAPI, redirects, auto-retries, and auto-decompression disabled), and `BoundedStreamReader` (hard 1 MiB cap). |
| `io.github.agrosu.apilink.oauth` | Conditional (`@ConditionalOnProperty(prefix = "apilink.oauth", name = "enabled", havingValue = "true")`) beans: `AesGcmKeyRingTokenCipher`, `JdbcTokenVault` (`JdbcClient`), `OAuth2TokenClient`, `OAuth2TokenCoordinator` (lock-free hot read + bounded per-key `ReentrantLock` refresh + `SmartLifecycle` drain), `OAuth2SetupController`, `OAuthEndpointRateLimitFilter`, `OAuthQueryScrubbingFilter`, plus always-on `CompositeCredentialProvider` (delegating `static-header` directly and `oauth2-authorization-code` to the coordinator when enabled). |
| `io.github.agrosu.apilink.connector.openapi` | Pure Jackson 3 (`tools.jackson.databind.*` + `jackson-dataformat-yaml`) startup compiler (`OpenApiCatalogLoader`, `SelectiveSchemaCompactor`, `OpenApiOperationSpec`, `OpenApiParameterSpec`) and runtime `OpenApiConnector` using Spring `RestClient.exchange(...)` streaming into `BoundedStreamReader`. |
| `io.github.agrosu.apilink.gateway` | `InvocationResult` (`Completed`, `Denied`), `Bucket4jRateLimiter`, `JsonTruncator`, `PiiRedactor` (Jackson 3 `JsonNode` + Google RE2J), `AuditLogger` (SLF4J `addKeyValue` under ECS JSON), and `ToolInvocationPipeline`. |
| `io.github.agrosu.apilink.security` | Three ordered `SecurityFilterChain` beans (runtime `/mcp/**` with body-size & `Origin` guard + `McpAuditFilter`; admin `/admin/oauth/**`; catch-all `/oauth/launch/*` & `/oauth/*/callback` → `.anyRequest().denyAll()`), with Actuator isolated on management port `8081`. |
| `io.github.agrosu.apilink.mcp` | Thin Spring AI 2.1 WebMVC stateless MCP adapter (`protocol=STATELESS`, `type=SYNC`, `/mcp`) registering `List<McpStatelessServerFeatures.SyncToolSpecification>` from `OpenApiConnector` and mapping `InvocationResult` to MCP `CallToolResult` payloads. |

### 3. Declarative Configuration Schema (`apilink.*`)

Configuration uses a strict versioned schema (`ignoreUnknownFields = false`). Unknown properties, empty `operation-ids`, dangling tool references, or `apilink.oauth.enabled=false` alongside an `oauth2-authorization-code` service fail startup closed:

```yaml
server:
  port: 8080
  shutdown: graceful
  tomcat:
    threads:
      max: 32
    accept-count: 32

management:
  server:
    port: 8081
  endpoints:
    web:
      exposure:
        include: health,prometheus
  endpoint:
    health:
      probes:
        enabled: true
      group:
        readiness:
          include: readinessState # +db appended automatically when apilink.oauth.enabled=true

spring:
  application:
    name: api-link
  lifecycle:
    timeout-per-shutdown-phase: 25s
  ai:
    mcp:
      server:
        protocol: STATELESS
        type: SYNC
        streamable-http:
          mcp-endpoint: /mcp

logging:
  structured:
    format:
      console: ecs

apilink:
  schema-version: 1
  security:
    mcp-bearer-tokens: # supports 1 active or [active, previous] for zero-downtime rotation
      - ${APILINK_MCP_TOKEN}
    admin-bearer-tokens:
      - ${APILINK_ADMIN_TOKEN}
    mcp-max-request-bytes: 65536
    allowed-mcp-origins: [] # optional Origin allowlist; rejects cross-origin browser requests when Origin header is present
  oauth:
    enabled: false # set true (with spring.datasource.*) when any service uses oauth2-authorization-code
    public-base-url: ${APILINK_PUBLIC_BASE_URL:} # required HTTPS URL when oauth.enabled=true
    state-ttl-seconds: 300
    public-endpoint-requests-per-minute: 30
    active-key-id: ${APILINK_ACTIVE_KEY_ID:v1}
    encryption-keys:
      v1: ${APILINK_ENCRYPTION_KEY_V1:} # base64 256-bit (32-byte) AES key
  defaults:
    max-tools-per-service: 25
    max-description-chars: 200
    connect-timeout-ms: 3000
    read-timeout-ms: 15000
    max-response-read-bytes: 1048576   # 1 MB hard stream cap
    max-response-return-bytes: 24576   # 24 KB default (validated range: 16384..32768)
    rate-limit:
      per-instance-read-per-minute: 60
      per-instance-write-per-minute: 5
      per-instance-write-per-hour: 30
    pii-redaction:
      enabled: true
      mask: "[REDACTED]"
      field-names: [email, phone, ssn, password, secret, token, authorization]
      built-in-patterns: [email, phone, jwt, bearer]
      custom-re2j-patterns: {} # operator-defined name -> RE2J pattern
    audit:
      include-payloads: false # reserved for future releases; raw payloads are never logged in v0.1
  services:
    shop:
      spec-path: classpath:specs/shop-v1.yaml # classpath: or file: only (http/https rejected at boot)
      spec-sha256: "e3b0c442..."
      base-url: https://api.shop.example.com
      allowed-hosts: [api.shop.example.com, auth.shop.example.com]
      connect-timeout-ms: 3000  # optional per-service override
      read-timeout-ms: 15000    # optional per-service override
      auth:
        # Variant A: OAuth 2.0 Authorization Code (requires apilink.oauth.enabled=true)
        type: oauth2-authorization-code
        authorize-url: https://auth.shop.example.com/oauth/authorize
        token-url: https://auth.shop.example.com/oauth/token
        client-id: ${SHOP_CLIENT_ID}
        client-secret: ${SHOP_CLIENT_SECRET}
        client-auth-method: client_secret_basic # client_secret_basic | client_secret_post | none
        scopes: [orders.read, notes.write]
        scope-delimiter: " "
        pkce-enabled: true
        refresh-skew-seconds: 60
        extra-authorize-params: {}
        extra-token-params: {}
      expose:
        operation-ids: [listOrders, getOrder, createOrderNote] # explicit operationId or "METHOD /path"
        read-overrides: [] # explicit POST selectors classified as READ (logged WARN at boot)
        enabled-write-tools: [shop__createOrderNote] # normalized <service>__<tool> names; DELETE rejected at boot
    inventory:
      spec-path: file:/etc/apilink/specs/inventory-v1.yaml
      spec-sha256: "9f86d081..."
      base-url: https://api.inventory.example.com
      allowed-hosts: [api.inventory.example.com]
      auth:
        # Variant B: Unified Static Header (covers Bearer, API Key, and Basic headers)
        type: static-header
        header-name: Authorization     # e.g. Authorization or X-API-Key
        header-prefix: "Bearer "       # optional prefix ("" for raw API key, "Basic " for pre-encoded basic)
        value: ${INVENTORY_API_TOKEN}
      expose:
        operation-ids: [listStock]
```

### 4. Conditional PostgreSQL Schema & OAuth 2.0 Token Vault

When `apilink.oauth.enabled=true`, Flyway (`spring-boot-starter-flyway` + `flyway-database-postgresql`) manages two tables in `V1__init_oauth_vault.sql`. When `apilink.oauth.enabled=false`, DataSource, JDBC, and Flyway auto-configurations are excluded and the gateway starts with zero database dependencies.

```sql
CREATE TABLE oauth_tokens (
    owner_id                 VARCHAR(64)  NOT NULL,
    service_id               VARCHAR(64)  NOT NULL,
    status                   VARCHAR(24)  NOT NULL, -- ACTIVE | REAUTH_REQUIRED
    key_id                   VARCHAR(64)  NOT NULL,
    access_token_iv          BYTEA        NOT NULL,
    access_token_ct          BYTEA        NOT NULL,
    refresh_token_iv         BYTEA,
    refresh_token_ct         BYTEA,
    token_type               VARCHAR(32)  NOT NULL DEFAULT 'Bearer',
    scopes                   TEXT,
    access_token_expires_at  TIMESTAMPTZ  NOT NULL,
    refresh_token_expires_at TIMESTAMPTZ,
    last_error_code          VARCHAR(128),
    version                  BIGINT       NOT NULL DEFAULT 0,
    updated_at               TIMESTAMPTZ  NOT NULL DEFAULT now(),
    PRIMARY KEY (owner_id, service_id)
);

CREATE TABLE oauth_pending_flows (
    state_hash               CHAR(64)     PRIMARY KEY, -- SHA-256 hex of state
    launch_ticket_hash       CHAR(64)     NOT NULL UNIQUE,
    owner_id                 VARCHAR(64)  NOT NULL,
    service_id               VARCHAR(64)  NOT NULL,
    key_id                   VARCHAR(64)  NOT NULL,
    pkce_verifier_iv         BYTEA,
    pkce_verifier_ct         BYTEA,
    browser_binding_hash     CHAR(64)     NOT NULL, -- SHA-256 hex of cookie nonce
    launch_consumed_at       TIMESTAMPTZ,
    expires_at               TIMESTAMPTZ  NOT NULL,
    created_at               TIMESTAMPTZ  NOT NULL DEFAULT now()
);
CREATE INDEX idx_oauth_pending_flows_expires_at ON oauth_pending_flows (expires_at);
```

#### Headless-Initiated Browser OAuth 2.0 Setup Flow

1. **Start (`POST /admin/oauth/{serviceId}/start`, Admin Bearer Auth):** Validates `serviceId` exists and uses `oauth2-authorization-code` (`404`/`400` otherwise). Generates a 256-bit (`32-byte` `SecureRandom`, Base64URL without padding) `launchTicket`, stores its lowercase SHA-256 `launch_ticket_hash` alongside placeholder `state_hash`/`browser_binding_hash` in `oauth_pending_flows` (purging expired rows inline), logs `OAUTH_LINK_STARTED`, and returns `{ "launchUrl": "<public-base-url>/oauth/launch/<launchTicket>", "expiresAt": "..." }`.
2. **Launch (`GET /oauth/launch/{ticket}`, No Static Key, Rate-Limited by `OAuthEndpointRateLimitFilter`):** Atomically claims the unconsumed, unexpired `launch_ticket_hash` row (`UPDATE oauth_pending_flows SET launch_consumed_at = now() WHERE launch_ticket_hash = :h AND launch_consumed_at IS NULL AND expires_at > now() RETURNING ...`; `403` on miss/replay/expiry) and in the same short transaction generates fresh 256-bit `state`, `browserNonce`, and optional PKCE `codeVerifier`, encrypts `codeVerifier` via `TokenCipher` (AAD `ownerId|serviceId|pkce_verifier|<stateHash>`), and replaces the placeholders with the real `state_hash`, `browser_binding_hash`, and ciphertext (never storing raw `state` or `browserNonce`). Sets `Set-Cookie: apilink_oauth_bind=<browserNonce>; Path=/oauth/<serviceId>/callback; HttpOnly; Secure; SameSite=Lax; Max-Age=300` (omitting `Secure` only under explicit `local` profile) and redirects (`302`) to `authorize-url` with `redirect_uri = <public-base-url>/oauth/<serviceId>/callback`, `state`, S256 `code_challenge`, and `extra-authorize-params`. Scoping the cookie `Path` to `/oauth/<serviceId>/callback` allows linking multiple services in parallel browser tabs without clobbering cookies.
3. **Callback (`GET /oauth/{serviceId}/callback`, No Static Key, Rate-Limited by `OAuthEndpointRateLimitFilter`):**
    *   If RFC 6749 error parameters (`?error=...`) are present, clears the cookie, consumes any matching `state_hash`, logs `OAUTH_LINK_FAILED` (recording only the bounded `error` code, never `error_description` or query strings), and returns `400` with a static error page (`Cache-Control: no-store`, `Referrer-Policy: no-referrer`).
    *   Otherwise fails closed (`403`) unless `apilink_oauth_bind` matches `browser_binding_hash` AND atomic `DELETE FROM oauth_pending_flows WHERE state_hash = :h AND service_id = :sid AND launch_consumed_at IS NOT NULL AND expires_at > now() RETURNING ...` returns a row.
    *   Exchanges `code` + `codeVerifier` at `token-url` via the dedicated OAuth Apache HttpClient 5 pool (`Accept: application/json`), encrypts tokens via `TokenCipher`, upserts `oauth_tokens` with `status = ACTIVE`, clears the cookie, emits `OAUTH_LINK_COMPLETED`, and returns a static HTML confirmation page with `Cache-Control: no-store` and `Referrer-Policy: no-referrer`. `OAuthQueryScrubbingFilter` strips query strings from `/oauth/**` logging.

#### Single-Flight Non-Blocking OAuth 2.0 Refresh Coordinator

Because v0.1 deploys as a single-active-writer ECS task (`maximumPercent=100, minimumHealthyPercent=0`), token refresh coordination needs no distributed database lease columns or peer-polling loop. Valid-token reads execute lock-free so concurrent requests do not serialize behind an exclusive lock:

```mermaid
sequenceDiagram
    participant Thread as Tomcat Worker Thread
    participant Coord as OAuth2TokenCoordinator
    participant DB as PostgreSQL (HikariCP)
    participant IdP as Upstream OAuth 2.0 Token Endpoint

    Thread->>Coord: resolveCredential(ownerId, serviceId)
    Coord->>DB: Lock-free read oauth_tokens (<10ms)
    alt Row missing or status == REAUTH_REQUIRED
        DB-->>Coord: missing / REAUTH_REQUIRED
        Coord-->>Thread: Fail closed (REAUTH_REQUIRED, no IdP call)
    else Access token valid beyond refresh-skew-seconds
        DB-->>Coord: valid encrypted access token + version
        Coord-->>Thread: decrypt via TokenCipher & return
    else Expired or within refresh-skew-seconds
        Coord->>Coord: tryLock(10s) on per-key ReentrantLock
        Coord->>DB: Tx 1 (<10ms): re-read oauth_tokens & release connection
        alt Already refreshed by peer thread
            DB-->>Coord: fresh access token
            Coord-->>Thread: decrypt & return
        else Still expired (DB connection released)
            Coord->>IdP: POST token-url (OAuth HttpClient 5: 3s conn + 7s read = 10s combined budget)
            alt 200 OK
                Coord->>DB: Tx 2 (up to 3 retries, 100/200/400ms): UPDATE ... WHERE version=:v, version+1 (preserve old refresh_token if omitted)
                DB-->>Coord: committed
                Coord-->>Thread: return fresh access token
            else invalid_grant / invalid_client / unauthorized_client
                Coord->>DB: Tx 2: SET status='REAUTH_REQUIRED', last_error_code=:err
                Coord-->>Thread: Fail closed (REAUTH_REQUIRED) + increment apilink.oauth.reauth.required
            else Transient 5xx / 429 / timeout
                Coord-->>Thread: Fail closed (UPSTREAM_ERROR / RATE_LIMITED, row unchanged)
            end
        end
        Coord->>Coord: release ReentrantLock
    end
```

*   **Graceful shutdown (`SmartLifecycle`):** Active refreshes register on a `Phaser` stopped at `phase = Integer.MAX_VALUE - 1000` (before Tomcat destroys connections) so ECS `SIGTERM` waits for in-flight Tx 2 commits within the 25s shutdown timeout.
*   **Fatal Tx 2 persistence failure:** If all 3 Tx 2 retries fail after the upstream IdP returns `200 OK`, the coordinator logs `ERROR` (`OAUTH_REFRESH_FAILED`), increments `apilink.oauth.refresh.persist.failures`, and fails the request closed.
*   **Encryption (`TokenCipher` SPI):** `AES/GCM/NoPadding` with 128-bit authentication tag, fresh 96-bit `SecureRandom` IV per field write, strict 32-byte Base64-decoded keys, and UTF-8 canonical AAD (`owner_id|service_id|access_token`, `owner_id|service_id|refresh_token`, or `owner_id|service_id|pkce_verifier|<state_hash>`). Decrypt looks up `key_id` in `apilink.oauth.encryption-keys`; every write/refresh re-encrypts under `active-key-id`.

### 5. OpenAPI 3.x Startup Compilation & Request Execution Pipeline

#### Startup Compilation (Native Jackson 3)

*   **Spec Pinning & Parsing:** Reject any `spec-path` using `http://` or `https://`. Compute SHA-256 of the local `classpath:`/`file:` bytes and fail boot on mismatch against `spec-sha256`. Parse YAML or JSON directly with Boot 4.2's `tools.jackson.dataformat.yaml.YAMLMapper` into `tools.jackson.databind.JsonNode`, verifying `openapi` starts with `3.0.` or `3.1.`.
*   **Explicit Allowlisting & Classification:** Match operations strictly against `expose.operation-ids` (each entry is either an exact OpenAPI `operationId` or `"METHOD /path"` for operations lacking `operationId`). Fail boot if `expose.operation-ids` is empty, matches zero operations, or contains any unmatched selector in `operation-ids`, `read-overrides`, or `enabled-write-tools`. Ignore spec `servers:` completely (always use configured `base-url`).
*   **Action Classification (`ActionType` in `spi`):**
    *   `DELETE` → `DESTRUCTIVE` (hard-banned at boot if listed in `enabled-write-tools` or `read-overrides`; never exposed in v0.1).
    *   `GET`, `HEAD`, or `POST` explicitly listed in `read-overrides` (logged `WARN` at boot) → `READ`.
    *   `POST`, `PUT`, `PATCH` (not in `read-overrides`) → `WRITE` (compiled and registered in `tools/list` **only** if its normalized `<service>__<tool>` name is present in `enabled-write-tools`).
    *   All other HTTP methods (`OPTIONS`, `TRACE`, `CONNECT`, non-standard) → `UNKNOWN` (excluded at boot and rejected fail-closed at runtime).
*   **Tool Naming & Canonical Collision-Free MCP Schema:**
    *   Tool name preserves exact `operationId` casing: `<service>__<operationId>` (fallback `<service>__<method>_<sanitized_path>` replacing non-`[a-zA-Z0-9_-]` with `_`). Fail boot if any tool name exceeds 64 characters, contains invalid characters, collides with another tool, or if active tool count exceeds `max-tools-per-service`.
    *   Merge path-level and operation-level parameters (operation overrides path on `(name, location)`). Produce a **nested, collision-free** MCP `inputJsonSchema` with optional top-level keys `path`, `query`, `headers`, and `body` (omitting empty sections; marking sections containing required inputs as `required`). Support `application/json` and `application/x-www-form-urlencoded` request bodies; fail boot on unsupported media types (e.g., `multipart/form-data`).
    *   Run `SelectiveSchemaCompactor` (`maxDepth = 8`, cycle fallback `{"type": "object"}`, `allOf` property merge, OAS 3.1 `type: ["T", "null"]` → `"type": "T"`, nullable `anyOf`/`oneOf` collapse with `{"type": "object"}` fallback for complex unions, fail boot on any non-local `$ref` not starting with `#/`, strip `examples`/`externalDocs`, cap descriptions to `max-description-chars`) **only on active operations**. Emit immutable `OpenApiOperationSpec` records and discard the raw root `JsonNode` before boot completes.
    *   Log a non-sensitive `INFO`/`WARN` startup summary listing every exposed tool, its `ActionType`, `read-overrides`, and enabled `WRITE` tools.

#### Runtime Execution Pipeline (7 Steps)

1. **Auth & Context:** Security Chain 1 validates runtime MCP bearer token, inbound body size (`<= 64 KB`), and `Origin` header. `McpAuditFilter` wraps `/mcp/**` so calls to unregistered/disabled tools rejected by Spring AI still emit structured `TOOL_DENIED` audit logs. `McpToolRegistrationConfig` builds `ExecutionContext(ownerId="default", actorType="MCP_CLIENT", actorId="runtime-token", correlationId, mcpRequestId, apilinkRequestId)`.
2. **Policy & Input Validation:** Verify the resolved tool is permitted (`READ` or explicitly opted-in `WRITE`; deny `DESTRUCTIVE`/`UNKNOWN`). Validate `arguments` against `OpenApiOperationSpec`'s `inputJsonSchema` via `com.networknt:json-schema-validator` (Jackson 3 native). Reject path/query values containing `..`, `/`, `%2f`, `%2e`, `\`, `%5c`, `%00`, `#`, `?`, `@`, or CRLF, and reject forbidden headers (`Authorization`, `Host`, `Cookie`, configured static auth header, and hop-by-hop/proxy headers `Transfer-Encoding`, `Content-Length`, `Connection`, `TE`, `Proxy-Authorization`, `X-Forwarded-*`).
3. **Rate Limit & Write Budget (`RateLimiter` SPI):** Enforce Bucket4j per-service read bucket (`60/min` greedy refill) or single multi-bandwidth write bucket (`5/min` + `30/hour` atomic consumption so hourly denials do not drain minute tokens). On exhaustion, return `RATE_LIMITED` with `retryAfterSeconds`.
4. **Pre-Call Write Audit:** For `WRITE` tools, log `TOOL_ATTEMPT` *before* dispatching HTTP. Transport-level HTTP retries are disabled for all methods, and `WRITE` tools **never** auto-retry on `401`.
5. **Credential Resolution & Upstream Call:** `ToolInvocationPipeline` fetches `ResolvedCredential` via `CredentialProvider` (`static-header` or `OAuth2TokenCoordinator`) and invokes `OpenApiConnector`. `OpenApiConnector` builds RFC 3986-encoded URLs against `base-url`, verifies host membership in `service.allowed-hosts` via `AllowedHostsInterceptor`, sends over the OpenAPI Apache HttpClient 5 pool (stateless `SsrfValidatingDnsResolver`, redirects disabled, auto-decompression disabled), and streams the response via `RestClient.exchange(...)` into `BoundedStreamReader` (hard 1 MB cap + `Content-Length` fast-fail). On upstream `401` for OAuth 2.0 **`READ` tools only**, `ToolInvocationPipeline` invokes `CredentialProvider.forceRefreshIfVersionMatches` (guarded by a 30s per-token-epoch cooldown against `401` refresh storms) and retries once. On upstream `429`, propagate parsed `Retry-After` as `RATE_LIMITED` without auto-retrying.
6. **Truncate-Before-Redact Response Processing (Fail-Closed):**
    *   Handle `204 No Content` or empty `200`/`201`/`202` bodies as `{"status": <code>, "empty": true}`.
    *   On upstream `4xx`/`5xx`, never return raw upstream HTML/text; extract at most a 256-char sanitized/RE2J-redacted summary and return `UPSTREAM_ERROR`.
    *   Parse `2xx` JSON via Jackson 3 `tools.jackson.databind.JsonNode` (fail closed with `UPSTREAM_ERROR` on non-JSON/malformed bodies).
    *   Run structural `JsonTruncator` **before** PII redaction (targeting `max-response-return-bytes` with 10% headroom so RE2J runs only on surviving data): drop trailing elements of top-level arrays (or the largest array inside a top-level object envelope) and wrap as `{"data": [...], "truncated": true, "returnedCount": N, "totalCount": M, "hint": "Narrow query filters to retrieve fewer items."}`. If an oversized response is a single non-array object or single element exceeding the cap, fail closed with `RESPONSE_TOO_LARGE`.
    *   Run `PiiRedactor` over the surviving `JsonNode` tree (max recursion depth 64; case-insensitive substring match against `field-names` redacting string and non-string values alike, plus object-key and string-leaf scanning using compiled Google RE2J patterns for `email`, `phone`, `jwt`, `bearer`, and `custom-re2j-patterns`). Any unexpected redaction/depth error fails closed with `REDACTION_FAILED`. Verify final compact JSON fits within `max-response-return-bytes`.
7. **Post-Call Audit & Metrics:** Emit single-line ECS structured JSON via SLF4J `log.atInfo().addKeyValue(...)` with `snake_case` fields (`event_type`, `trace_id`, `correlation_id`, `mcp_request_id`, `apilink_request_id`, `upstream_request_id`, `owner_id`, `actor_type`, `actor_id`, `service_id`, `tool_name`, `path_template`, `decision`, `upstream_status`, `latency_ms_total`, `latency_ms_upstream`, `redacted_field_count`, `response_truncated`, `response_bytes`) and update Micrometer meters (`apilink.tool.calls`, `apilink.tool.duration`, `apilink.upstream.duration`, `apilink.pii.redactions`) with bounded labels (`tool`, `method`, `outcome`). Audit event taxonomy covers `TOOL_ATTEMPT`, `TOOL_RESULT`, `TOOL_DENIED`, `OAUTH_LINK_STARTED`, `OAUTH_LINK_COMPLETED`, `OAUTH_LINK_FAILED`, `OAUTH_REFRESH_FAILED`, `OAUTH_REAUTH_REQUIRED`, and `AUTH_REJECTED`.

#### Standardized MCP Tool Errors (`isError: true`)

Every gateway denial or upstream failure returns a JSON text payload `{ "code": "...", "message": "...", "retryable": true|false, "retryAfterSeconds"?: <int> }` (signaling the MCP client whether and when to retry) using six codes:

| Code | Trigger / Exception Mapping | `retryable` |
| :--- | :--- | :---: |
| `RATE_LIMITED` | Bucket4j read/write quota breach, upstream `429`, or refresh `tryLock` timeout | `true` (with `retryAfterSeconds`) |
| `INVALID_ARGUMENTS` | JSON Schema validation failure, path-traversal/delimiter rejection, or forbidden header | `false` |
| `REAUTH_REQUIRED` | Missing `oauth_tokens` row for OAuth 2.0 service, `status = REAUTH_REQUIRED`, or `invalid_grant`/`invalid_client` | `false` |
| `RESPONSE_TOO_LARGE` | `ResponseTooLargeException` (> 1 MB read cap) or non-truncatable single object > `max-response-return-bytes` | `false` |
| `REDACTION_FAILED` | `PiiRedactor` max-depth breach or unexpected redaction failure (fail closed) | `false` |
| `UPSTREAM_ERROR` | `SsrfBlockedException` (sanitized message), malformed/non-JSON body, upstream `4xx`/`5xx`, or connect/read timeout | `true` on `5xx`/timeout, `false` on `4xx`/SSRF |

### 6. Non-Functional Requirements

*   **Security & Privacy:**
    *   All secrets injected via environment variables / AWS Secrets Manager; Actuator `/env`, `/configprops`, and `/heapdump` disabled (`management.endpoints.web.exposure.include=health,prometheus` served strictly on internal management port `8081`).
    *   `SsrfIpValidator` blocks IPv4 `127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16` (including `169.254.170.2` and `169.254.169.254`), `100.64.0.0/10`, `0.0.0.0/8`, `192.0.2.0/24`, `198.18.0.0/15`, `198.51.100.0/24`, `203.0.113.0/24`, `224.0.0.0/4`, `240.0.0.0/4`; IPv6 `::1/128`, `::/128`, `fe80::/10`, `fc00::/7`, `ff00::/8`, `100::/64`, `2001:db8::/32`, `64:ff9b::/96`, `64:ff9b:1::/48`; and unwrapped IPv4-mapped IPv6 `::ffff:0:0/96`. Raw IP literals in configured URLs are rejected outside `local` profile; TLS SNI and hostname verification remain bound to the original hostname. Loopback (`127.0.0.1`, `::1`) and HTTP bypass are active strictly under `local` profile, which refuses to boot if `prod` profile is also active.
    *   Bearer tokens are compared via SHA-256-normalized `MessageDigest.isEqual` (eliminating length timing leaks), must be distinct between MCP and admin chains in all profiles (including `local`), and must be >= 32 characters outside the `local` profile.
    *   Query strings on `/oauth/**`, `Authorization` headers, cookies, and raw exception payloads are scrubbed at the logging boundary; `audit.include-payloads` is reserved for future releases (`false` in v0.1; raw payloads are never logged).
*   **Performance, Memory & Threading:**
    *   ECS Fargate baseline `0.5–1 vCPU / 1 GB RAM`, `-XX:MaxRAMPercentage=65.0`, `-XX:+ExitOnOutOfMemoryError`.
    *   Bounded Tomcat platform threads (`server.tomcat.threads.max=32`, `accept-count=32`) cap worst-case concurrent in-flight 1 MB buffers without Virtual Thread pinning fragility.
    *   When `apilink.oauth.enabled=true`: HikariCP `maximum-pool-size=10`, `connection-timeout=3000ms`.
    *   Segmented Apache HttpClient 5 pools: OAuth 2.0 (`maxConnTotal=20, maxConnPerRoute=10`, `3s` connect + `7s` read = `10s` combined budget) and OpenAPI (`maxConnTotal=64, maxConnPerRoute=16`, default `3s` connect / `15s` read, configurable per service, idle eviction `30s`).
*   **Rollout, Health & Rollback:**
    *   Built-in Spring Boot Actuator probes on port `8081` (`/actuator/health/liveness`, `/actuator/health/readiness` including `readinessState` and, when OAuth 2.0 is enabled, `db`); never probes third-party upstream APIs.
    *   `server.shutdown=graceful` with `spring.lifecycle.timeout-per-shutdown-phase=25s` (< ECS `stopTimeout=30s`).
    *   Single-active-writer ECS deployment (`maximumPercent=100, minimumHealthyPercent=0`) with pinned OpenAPI specs and backward-compatible Flyway migrations allows predictable task-definition rollbacks without tool-contract drift.

## Risks & Mitigations

| Risk / Limit | Impact | v0.1 Mitigation & Accepted Boundary |
| :--- | :--- | :--- |
| **Indirect Prompt Injection on Opt-In `WRITE` Tools** | Attacker-controlled text inside an upstream response (e.g., customer note) could trick the LLM into invoking an opted-in `WRITE` tool. | v0.1 restricts writes to explicit `enabled-write-tools`, caps blast radius with strict minute + hourly write budgets, hard-bans `DELETE`, and logs `TOOL_ATTEMPT`/`TOOL_RESULT`. Human-in-the-loop approval queues remain deferred to v0.2; operators should opt in only low-impact idempotent writes in v0.1. |
| **In-Memory Rate-Limit & Write-Budget Reset on Restart** | Container restarts or deploys reset Bucket4j counters to zero, temporarily permitting an additional burst up to one hourly budget. | Accepted v0.1 single-task limit (documented explicitly in Non-Goals). Single-active-writer deploys (`maximumPercent=100`) prevent 2x concurrent task drift; v0.2 adds distributed backing behind `RateLimiter`. |
| **Ungraceful Crash Between IdP Token Rotation & Tx 2 Commit** | If the container receives `SIGKILL`, OOM-exits, or loses RDS connectivity after an upstream IdP rotates a single-use refresh token and before Tx 2 commits, the stored refresh token becomes stale. | Graceful `SIGTERM` drains active Tx 2 commits via `SmartLifecycle` `Phaser` and retries Tx 2 up to 3 times. Residual hard-crash failures trigger `invalid_grant` on next refresh, flip the row to `REAUTH_REQUIRED`, increment `apilink.oauth.reauth.required`, and recover cleanly via one browser re-link. |
| **RDS Outage Blast Radius** | When `apilink.oauth.enabled=true`, an RDS outage flips `/actuator/health/readiness` (`db`) to `DOWN` and blocks OAuth 2.0 tool calls. | Static-only deployments run with `apilink.oauth.enabled=false` and have zero RDS dependency. Mixed deployments fail closed cleanly on OAuth 2.0 services until RDS recovers. |
| **Idle-Row Encryption Key Rotation** | Lazy re-encryption on refresh leaves idle OAuth 2.0 rows encrypted under an older `key_id` indefinitely until refreshed or re-linked. | Operators must retain prior `key_id` entries in `apilink.oauth.encryption-keys` until idle services refresh or are re-linked (query `SELECT DISTINCT key_id FROM oauth_tokens` before retiring an old key). Dual bearer-token lists allow zero-downtime rotation of `/mcp` and `/admin/oauth/**` tokens. |
| **Spring Boot 4.2.0 / Spring AI 2.1.0 Ecosystem Maturity** | Spring Boot 4.2.0 and Spring AI 2.1.0 are recent releases; subtle auto-configuration or MCP transport edge cases may surface during Phase 0. | Phase 0 runs a mandatory compilation, `dependency:tree`, and live `POST /mcp` smoke-test spike before any downstream gateway modules are built. |

## Open Questions

*   **Question 1 (Phase 0 Spring AI 2.1.0 Stateless MCP Verification):** Dropping `swagger-parser` eliminates Jackson 2 databind/core from the runtime classpath (retaining only `com.fasterxml.jackson.core:jackson-annotations`, which Jackson 3 requires), and local BOM/bytecode checks confirm `spring-boot-dependencies:4.2.0`, `spring-ai-bom:2.1.0`, `mcp-core:2.2.0`, `testcontainers-bom:2.0.5`, and `com.networknt:json-schema-validator:3.0.8` align on Jackson 3 (`tools.jackson:jackson-bom:3.1.8`). Phase 0 must verify via a live `@SpringBootTest` spike (`ApiLinkContextLoadIT`) before Phase 1 begins that (a) `List<McpStatelessServerFeatures.SyncToolSpecification>` registers tools on `POST /mcp`, and (b) `OAuthAutoConfigurationImportFilter` suppresses Boot 4.2 JDBC/Flyway startup when `apilink.oauth.enabled=false`. Phase 5 (`McpEndToEndIT`) verifies `McpAuditFilter` captures unknown-tool `tools/call` rejections.

--------------------------------------------------------------------------------

## Alternatives Considered

### Alternative A: Reuse `spring-boot-starter-oauth2-client` (`JdbcOAuth2AuthorizedClientService`)

*   **Pros:** Built into Spring Security; avoids writing ~300 lines of custom JDBC token persistence and OAuth 2.0 form-exchange code.
*   **Cons:** Persists access and refresh tokens in plaintext `bytea` without encryption hooks, key-versioning (`key_id`), or AAD binding; lacks single-flight refresh locking for rotating refresh tokens; omits `refresh_token_expires_at` and `REAUTH_REQUIRED` circuit-breaker columns; introduces servlet `HttpSession` state.
*   **Reason for Rejection:** Security and rotating-refresh concurrency failure modes outweigh the small amount of custom JDBC/HTTP code saved.

### Alternative B: Hold PostgreSQL `SELECT ... FOR UPDATE` Across Outbound HTTP Token Refreshes (or Use Advisory Locks / Distributed DB Leases in v0.1)

*   **Pros:** `SELECT ... FOR UPDATE` or `pg_advisory_xact_lock` keeps locking inside PostgreSQL; a 3-phase DB lease supports multi-task `maximumPercent=200` rolling deploys.
*   **Cons:** Holding any transaction/session lock across 5–10s external IdP HTTP calls holds a HikariCP connection open during upstream stalls and risks `idle_in_transaction_session_timeout`. Conversely, building a distributed 3-phase DB lease with lease-stealing and jittered polling adds split-brain complexity for a single-owner, single-task (`maximumPercent=100`) v0.1 service.
*   **Reason for Rejection:** Under single-active-writer ECS deployment, an in-JVM per-key `ReentrantLock` with short Tx 1 / HTTP / Tx 2 CAS avoids both DB-connection pinning and distributed-lease complexity.

### Alternative C: Stateless YAML-Only OpenAPI Proxy With Static Credentials Only

*   **Pros:** Zero database infrastructure; minimal container footprint.
*   **Cons:** Cannot maintain OAuth 2.0 sessions whose access tokens expire every 1–2 hours and whose refresh tokens rotate atomically on use.
*   **Reason for Rejection:** Real-world business APIs require stateful OAuth 2.0 token storage and atomic refresh handling; making PostgreSQL conditional (`apilink.oauth.enabled`) preserves zero-DB operation for static-only users while supporting OAuth 2.0 when needed.

### Alternative D: Ship a Hardcoded Vendor Connector (QuickBooks or Shopify) Inside v0.1

*   **Pros:** Immediate out-of-the-box integration with a specific SaaS platform, including non-OpenAPI GraphQL or custom query endpoints.
*   **Cons:** Couples the core gateway repository to third-party vendor schemas and query dialects before the generic OpenAPI 3.x + OAuth 2.0 engine and security guardrails are verified.
*   **Reason for Rejection:** Keeps v0.1 strictly vendor-agnostic and verified against an adversarial local mock OAuth 2.0/OpenAPI test harness, reserving vendor adapters for v0.2.

### Alternative E: Adopt Existing Open-Source Gateways (LiteLLM Proxy / Apache APISIX)

*   **Pros:** Provide existing OpenAPI-to-MCP plugins, rate limits, and basic masking out of the box.
*   **Cons:** Requires adapting external Python/Lua/Nginx plugin ecosystems around ApiLink's Java/Spring ownership, encrypted PostgreSQL rotating-OAuth 2.0 vault, and planned v0.2 approval queue.
*   **Reason for Rejection:** Owning a focused Java 21 / Spring Boot gateway under `io.github.agrosu.apilink` provides direct control over OAuth 2.0 vaulting, fail-closed policies, and future approval workflows.

### Alternative F: Keep `openlink.llm` / `apilink.llm` Provider Keys Inside the MCP Gateway

*   **Pros:** Centralizes LLM provider configuration alongside OpenAPI service config in one YAML file (as originally sketched in `README.md` under `openlink.llm`).
*   **Cons:** The separate Chat/Agent application—not the MCP server—calls the LLM; holding LLM API keys inside the gateway creates dead configuration and doubles credential blast radius inside the container.
*   **Reason for Rejection:** Separates concerns cleanly by keeping LLM keys strictly in the external MCP client application.

### Alternative G: Use `io.swagger.parser.v3:swagger-parser` (Jackson 2) Instead of Native Jackson 3 YAML Parsing

*   **Pros:** Built-in Swagger 2.0-to-3.0 conversion and exhaustive OpenAPI spec validation.
*   **Cons:** Pulls Jackson 2 (`com.fasterxml.jackson.*`) onto a Spring Boot 4.2 / Jackson 3 (`tools.jackson.*`) classpath, requires disabling its resolver (`resolve=false`) to avoid remote `$ref` SSRF and heap spikes, and still requires writing `SelectiveSchemaCompactor` anyway.
*   **Reason for Rejection:** Parsing pinned OpenAPI 3.x YAML/JSON directly via Boot-4.2-managed `jackson-dataformat-yaml` into Jackson 3 `JsonNode` eliminates Jackson 2 coexistence risk and reduces startup heap usage.

### Alternative H: Use JDK `HttpClient` Instead of Apache HttpClient 5

*   **Pros:** Built into the JDK with zero extra Maven dependency.
*   **Cons:** Does not expose a pluggable `DnsResolver` to pin validated `InetAddress` results directly to the TCP connection, leaving pre-flight DNS checks vulnerable to TOCTOU DNS rebinding against AWS ECS metadata endpoints (`169.254.170.2`).
*   **Reason for Rejection:** Cannot guarantee DNS-pinned SSRF protection; standardized on Boot-4.2-managed Apache HttpClient 5 (`5.6.5`).

### Alternative I: Protect `/oauth/{serviceId}/callback` With Static API-Key Header or Unauthenticated `permitAll`

*   **Pros:** Avoids `oauth_pending_flows` launch tickets and browser-binding cookies.
*   **Cons:** Browser `302 GET` redirects from upstream IdPs cannot attach `Authorization` headers (failing with `401`), query-string keys leak secrets into logs/history, and unauthenticated `permitAll` opens OAuth Login CSRF (account swapping).
*   **Reason for Rejection:** Breaks standard browser OAuth redirects or opens account-swapping attacks; replaced with headless-initiated one-time launch ticket plus per-service `SameSite=Lax` cookie binding.

### Alternative J: Built-In Java Regexes Only or Field-Name-Only PII Redaction (No Google RE2J)

*   **Pros:** One fewer dependency (`re2j`), and field-name-only mode avoids regex maintenance.
*   **Cons:** Standard `java.util.regex` exposes operator-defined custom patterns to catastrophic backtracking (ReDoS) on untrusted upstream text; field-name-only mode leaks PII embedded in unstructured text fields (`notes`, `memo`, `description`).
*   **Reason for Rejection:** Google RE2J guarantees linear-time `O(n)` matching for both built-in and custom regexes on JSON keys and string leaves.

### Alternative K: Spring WebFlux (Reactive) or Java 21 Virtual Threads Instead of Bounded Tomcat Platform Threads

*   **Pros:** WebFlux handles long-lived SSE streams; Virtual Threads handle thousands of concurrent blocking sockets.
*   **Cons:** Stateless `POST /mcp` holds no SSE streams; WebFlux adds R2DBC/Reactor context complexity; Virtual Threads add carrier-pinning constraints and unbounded concurrency bursts (risking heap exhaustion on 1 MB responses) for a single-owner 60 req/min gateway.
*   **Reason for Rejection:** Bounded Tomcat platform threads (`max=32`) provide ample headroom for v0.1 while acting as a built-in memory/concurrency bulkhead.

### Alternative L: PostgreSQL-Backed Rate Limits / Write Budgets in v0.1

*   **Pros:** Preserves rate-limit and hourly write-budget counters across container restarts and multi-task deployments without Redis.
*   **Cons:** Couples static-only deployments to PostgreSQL and adds write amplification on every read tool call.
*   **Reason for Rejection:** In-memory Bucket4j behind `RateLimiter` keeps static-only deployments database-free in v0.1; PostgreSQL or Valkey backing can plug behind `RateLimiter` in v0.2.

### Alternative M: Live Remote `spec-url` Fetching at Boot

*   **Pros:** Picks up upstream spec edits on container restart without redeploying.
*   **Cons:** Causes ECS startup crash-loops during upstream documentation outages, introduces boot-time SSRF risk, and causes silent tool-contract drift across restarts.
*   **Reason for Rejection:** Violates ECS availability, SSRF isolation, and deterministic SHA-256-pinned tool contracts.

### Alternative N: Outbound Request PII Redaction

*   **Pros:** Applies a single redaction filter symmetrically in both directions.
*   **Cons:** Rewriting outbound parameters (such as an order lookup by customer email) to `[REDACTED]` silently corrupts upstream API queries and writes.
*   **Reason for Rejection:** Violates outbound request integrity; PII redaction applies strictly to upstream responses, error summaries, and logs.

### Alternative O: Retain `Open_Link` / `io.github.agrosu.openlink` or Underscored `io.github.agrosu.api_link`

*   **Pros:** Minimal rename diff against the initial scaffold.
*   **Cons:** Leaves a mismatch across repo docs, Maven coordinates, YAML keys, and Java packages (and underscores violate Java package naming conventions).
*   **Reason for Rejection:** Unifies cleanly on **ApiLink** (`io.github.agrosu:api-link`, `io.github.agrosu.apilink`, `apilink.*`).

## Future Improvements (v0.2+)

*   **Database-Backed Human Approval Queue & UI:** Introduce an async approval workflow for `WRITE` and `DESTRUCTIVE` tools so calls pause for human review without holding MCP HTTP connections open.
*   **Vendor-Specific Connector Modules:** Add curated adapters for non-OpenAPI or dynamic-tenant APIs (Shopify Admin GraphQL, QuickBooks Online `/query` + `realmId`, Amazon SP-API async reports, Jira `cloudid` / Salesforce `instance_url`).
*   **`oauth2-client-credentials`, Private-VPC `/exchange`, `field-projections`, and `max-page-limit`:** Add when concrete target APIs require non-interactive OAuth 2.0, non-public VPC linking, or response shaping beyond 24 KB structural truncation.
*   **Multi-Tenant Caller Isolation:** Add Spring Security OAuth 2.0 Resource Server (signed JWT verification) and server-side tenant parameter enforcement keyed on the existing `owner_id` schema boundary.
*   **AWS KMS Envelope Encryption & Distributed Rate Limits:** Swap in `AwsKmsTokenCipher` behind `TokenCipher` and ElastiCache Valkey / PostgreSQL backing behind `RateLimiter` for multi-task ECS deployments.

--------------------------------------------------------------------------------

## Detailed Implementation Plan

Implementation proceeds in seven incremental, testable phases (Phase 0 through Phase 6) starting with a **Phase 0 Dependency & MCP Spike**. Every phase ends with a runnable verification command leaving the repository compiling and passing tests.

### Exact Target File Allowlist (By Phase)

#### Phase 0 — Maven Coordinates, Verified Boot 4.2 / Spring AI 2.1 Spike, Local Infra & Package Migration

*   `pom.xml` *(Modify)*:
    *   Update `<groupId>` to `io.github.agrosu`, `<artifactId>` to `api-link`, `<name>` and `<description>` to `ApiLink`.
    *   Import `org.springframework.ai:spring-ai-bom:2.1.0` in `<dependencyManagement>`.
    *   Replace `spring-boot-starter` with `spring-boot-starter-webmvc` and add `spring-boot-starter-restclient`, `org.springframework.ai:spring-ai-starter-mcp-server-webmvc`, `spring-boot-starter-security`, `spring-boot-starter-validation`, `spring-boot-starter-actuator`, `spring-boot-starter-jdbc`, `spring-boot-starter-flyway`, `org.flywaydb:flyway-database-postgresql` (`runtime`), `org.postgresql:postgresql` (Boot 4.2.0 managed `42.7.14`), `org.apache.httpcomponents.client5:httpclient5` (Boot 4.2.0 managed `5.6.5`), `tools.jackson.dataformat:jackson-dataformat-yaml` (Boot 4.2.0 managed `3.1.8`), `com.networknt:json-schema-validator:3.0.8` (Jackson 3 native), `com.bucket4j:bucket4j_jdk17-core:8.23.0`, `com.google.re2j:re2j:1.8`, and `io.micrometer:micrometer-registry-prometheus`.
    *   Retain existing `spring-boot-starter-test` and add test dependencies (`test` scope): `spring-boot-starter-webmvc-test`, `spring-boot-starter-security-test`, `spring-boot-testcontainers`, `org.testcontainers:testcontainers-junit-jupiter`, and `org.testcontainers:testcontainers-postgresql` (Testcontainers 2.0.5 coordinates managed by Boot 4.2.0). Use JDK's built-in `com.sun.net.httpserver.HttpServer` for all HTTP/OAuth mocks (no WireMock dependency).
    *   Bind `org.apache.maven.plugins:maven-failsafe-plugin` (`integration-test` and `verify` goals) in `<build><plugins>` so `./mvnw verify` executes all `*IT.java` integration tests.
*   `src/main/java/org/arrowcast/apilink/ApiLinkApplication.java` *(Create)*: `@SpringBootApplication` + `@ConfigurationPropertiesScan("io.github.agrosu.apilink.config")`.
*   `src/main/java/org/arrowcast/apilink/config/OAuthAutoConfigurationImportFilter.java` *(Create)*: Implements `org.springframework.boot.autoconfigure.AutoConfigurationImportFilter` and `EnvironmentAware`; when `apilink.oauth.enabled` is not `true`, excludes Spring Boot 4.2.0's modular JDBC/Flyway auto-configurations: `org.springframework.boot.jdbc.autoconfigure.DataSourceAutoConfiguration`, `org.springframework.boot.jdbc.autoconfigure.DataSourceInitializationAutoConfiguration`, `org.springframework.boot.jdbc.autoconfigure.DataSourceTransactionManagerAutoConfiguration`, `org.springframework.boot.jdbc.autoconfigure.JdbcClientAutoConfiguration`, `org.springframework.boot.jdbc.autoconfigure.JdbcTemplateAutoConfiguration`, and `org.springframework.boot.flyway.autoconfigure.FlywayAutoConfiguration`.
*   `src/main/java/org/arrowcast/apilink/config/OAuthReadinessEnvironmentPostProcessor.java` *(Create)*: Implements `org.springframework.boot.EnvironmentPostProcessor` (Boot 4.x package) and `Ordered` (`getOrder() = ConfigDataEnvironmentPostProcessor.ORDER + 10` so it runs after `application.yaml`/`application-local.yaml` load); when `apilink.oauth.enabled=true`, adds a high-precedence property setting `management.endpoint.health.group.readiness.include=readinessState,db`.
*   `src/main/resources/META-INF/spring.factories` *(Create)*: Registers `org.springframework.boot.autoconfigure.AutoConfigurationImportFilter=io.github.agrosu.apilink.config.OAuthAutoConfigurationImportFilter` and `org.springframework.boot.EnvironmentPostProcessor=io.github.agrosu.apilink.config.OAuthReadinessEnvironmentPostProcessor`.
*   `src/main/resources/application.yaml` *(Modify)*: Configure `server.port: 8080`, `server.shutdown: graceful`, `server.forward-headers-strategy: native`, `server.tomcat.threads.max: 32`, `server.tomcat.accept-count: 32`, `management.server.port: 8081`, `management.endpoints.web.exposure.include: health,prometheus`, `management.endpoint.health.probes.enabled: true`, `management.endpoint.health.group.readiness.include: readinessState`, `spring.application.name: api-link`, `spring.lifecycle.timeout-per-shutdown-phase: 25s`, `spring.datasource.hikari.maximum-pool-size: 10`, `spring.datasource.hikari.connection-timeout: 3000`, `spring.ai.mcp.server.protocol: STATELESS`, `spring.ai.mcp.server.type: SYNC`, `spring.ai.mcp.server.streamable-http.mcp-endpoint: /mcp`, `logging.structured.format.console: ecs`, and `apilink.schema-version: 1` defaults with empty-default env placeholders (`${APILINK_MCP_TOKEN:}`, `${APILINK_ADMIN_TOKEN:}`, `${APILINK_PUBLIC_BASE_URL:}`, `${APILINK_ENCRYPTION_KEY_V1:}`).
*   `src/main/resources/application-local.yaml` *(Create)*: Local verification config (`spring.config.activate.on-profile: "local & !prod"`), wiring local Docker Compose PostgreSQL, fixed non-secret local dev tokens (`local-mcp-token-0123456789abcdef0123456789abcdef`, `local-admin-token-0123456789abcdef0123456789abcd`), fixed non-secret Base64 32-byte dev AES key, `apilink.oauth.enabled: true`, `apilink.oauth.public-base-url: http://127.0.0.1:8080`, and sample service `shop` pointing to `classpath:specs/local-mock-commerce-oas30.yaml` (with exact SHA-256) and `http://127.0.0.1:18089`.
*   `src/main/resources/specs/local-mock-commerce-oas30.yaml` *(Create)*: Sample OpenAPI 3.0 spec (`listOrders`, `getOrder`, `createOrderNote`, `updatePrice`, `deleteOrder`) used by both the local smoke test and ITs.
*   `src/main/resources/db/migration/V1__init_oauth_vault.sql` *(Create)*: Flyway migration creating `oauth_tokens`, `oauth_pending_flows`, and `idx_oauth_pending_flows_expires_at` matching Section 4.
*   `docker-compose.yml` *(Create)*: Launches PostgreSQL 16 with `pg_isready` health check for local runs.
*   `Dockerfile` *(Create)*: Multi-stage build using `eclipse-temurin:21-jdk-alpine` builder stage (`./mvnw -B package -DskipTests`) and `eclipse-temurin:21-jre-alpine` non-root runtime stage with `-XX:MaxRAMPercentage=65.0 -XX:+ExitOnOutOfMemoryError`, exposing `8080` and `8081`.
*   `src/test/java/org/arrowcast/apilink/ApiLinkContextLoadIT.java` *(Create)*: Two `@SpringBootTest` suites pre-seeded with valid >= 32-char test tokens, 32-byte AES key, and valid `shop` spec config (so Phase 1/4 validators remain green): (1) OAuth-enabled startup with Testcontainers PostgreSQL 16 + Flyway + an inline test `List<McpStatelessServerFeatures.SyncToolSpecification>` bean verifying live `POST /mcp` (`Accept: application/json, text/event-stream`) returns `tools/list`, and (2) static-only startup with `apilink.oauth.enabled=false` and zero PostgreSQL (`DataSource` bean absent).
*   `src/main/java/com/example/open_link/OpenLinkApplication.java` *(Delete)*
*   `src/test/java/com/example/open_link/OpenLinkApplicationTests.java` *(Delete)*
*   **Phase 0 Exit Checkpoint:** Run `./mvnw dependency:tree -Dscope=runtime` (confirm zero `com.fasterxml.jackson.core:jackson-core`, `jackson-databind`, or `jackson-dataformat-*` artifacts; `com.fasterxml.jackson.core:jackson-annotations` is expected by Jackson 3) and `./mvnw verify -Dit.test=ApiLinkContextLoadIT` (runs once under Failsafe with exit code `0`).

#### Phase 1 — Core SPIs, Domain Exceptions, Audit Logger & Validated Configuration (`spi`, `gateway`, `config`)

*   `src/main/java/org/arrowcast/apilink/spi/OwnerServiceKey.java` *(Create)*: `record OwnerServiceKey(String ownerId, String serviceId)`.
*   `src/main/java/org/arrowcast/apilink/spi/ExecutionContext.java` *(Create)*: `record ExecutionContext(String ownerId, String actorType, String actorId, String correlationId, String mcpRequestId, String apilinkRequestId)`.
*   `src/main/java/org/arrowcast/apilink/spi/ActionType.java` *(Create)*: `enum ActionType { READ, WRITE, DESTRUCTIVE, UNKNOWN }`.
*   `src/main/java/org/arrowcast/apilink/spi/ToolDefinition.java` *(Create)*: `record ToolDefinition(String toolName, String serviceId, String description, ActionType actionType, Map<String, Object> inputJsonSchema)`.
*   `src/main/java/org/arrowcast/apilink/spi/ToolCall.java` *(Create)*: `record ToolCall(String toolName, String serviceId, Map<String, Object> arguments, ExecutionContext context)`.
*   `src/main/java/org/arrowcast/apilink/spi/ToolExecutionOutput.java` *(Create)*: `record ToolExecutionOutput(int statusCode, byte[] rawBodyBytes, String contentType, String upstreamRequestId, OptionalLong retryAfterSeconds)`.
*   `src/main/java/org/arrowcast/apilink/spi/TokenCipher.java` *(Create)*: `encrypt(String keyId, byte[] plaintext, String aad)` / `decrypt(String keyId, byte[] iv, byte[] ciphertext, String aad)` plus nested `record EncryptedPayload(String keyId, byte[] iv, byte[] ciphertext)`.
*   `src/main/java/org/arrowcast/apilink/spi/CredentialProvider.java` *(Create)*: `resolve(OwnerServiceKey key)` returning nested `record ResolvedCredential(String headerName, String headerValue, OptionalLong tokenVersion)` + `forceRefreshIfVersionMatches(OwnerServiceKey key, long expectedVersion)`.
*   `src/main/java/org/arrowcast/apilink/spi/RateLimiter.java` *(Create)*: `tryConsume(OwnerServiceKey key, ActionType actionType)` returning nested `record RateLimitDecision(boolean allowed, long retryAfterSeconds)`.
*   `src/main/java/org/arrowcast/apilink/spi/ApiLinkException.java` *(Create)*: Concrete `RuntimeException` carrying nested `enum ErrorCode { RATE_LIMITED, INVALID_ARGUMENTS, REAUTH_REQUIRED, RESPONSE_TOO_LARGE, REDACTION_FAILED, UPSTREAM_ERROR }`, `boolean retryable`, and `Long retryAfterSeconds`.
*   `src/main/java/org/arrowcast/apilink/gateway/AuditLogger.java` *(Create)*: Emits single-line ECS JSON audit events (`TOOL_ATTEMPT`, `TOOL_RESULT`, `TOOL_DENIED`, `OAUTH_LINK_STARTED`, `OAUTH_LINK_COMPLETED`, `OAUTH_LINK_FAILED`, `OAUTH_REFRESH_FAILED`, `OAUTH_REAUTH_REQUIRED`, `AUTH_REJECTED`) via SLF4J `log.atInfo().addKeyValue(...)` and updates Micrometer meters (`apilink.tool.calls`, `apilink.tool.duration`, `apilink.upstream.duration`, `apilink.pii.redactions`, `apilink.oauth.reauth.required`, `apilink.oauth.refresh.persist.failures`). Created in Phase 1 so Phase 3 security/OAuth components use it directly without deferred modifications.
*   `src/main/java/org/arrowcast/apilink/config/ApiLinkProperties.java` *(Create)*: `@Validated @ConfigurationProperties(prefix = "apilink", ignoreUnknownFields = false)` immutable Java records covering `schemaVersion`, `security`, `oauth`, `defaults`, and `Map<String, ServiceConfig> services` (including both `oauth2-authorization-code` and `static-header` auth fields, per-service `connectTimeoutMs`/`readTimeoutMs`, and `expose`).
*   `src/main/java/org/arrowcast/apilink/config/ApiLinkConfigValidator.java` *(Create)*: `InitializingBean` enforcing fail-closed startup configuration checks (`schema-version == 1`, non-empty distinct MCP/admin tokens >= 32 chars outside `local`, `local` + `prod` profile refusal, HTTPS-only URLs & host membership in `allowed-hosts`, `apilink.oauth.enabled` consistency with `oauth2-authorization-code` services, 32-byte AES key decoding + `active-key-id` presence when OAuth is enabled, `max-response-return-bytes` in `[16384, 32768]`, non-empty `operation-ids`, and custom RE2J pattern compilation).
*   `src/test/java/org/arrowcast/apilink/config/ApiLinkConfigValidatorTest.java` *(Create)*: Unit tests for every fail-closed boot invariant, unknown-field rejection, and `static-header` vs OAuth 2.0 validation.
*   **Phase 1 Exit Checkpoint:** `./mvnw test -Dtest=ApiLinkConfigValidatorTest` passes with zero failures.

#### Phase 2 — Dedicated SSRF-Hardened Apache HttpClient 5 (`http`)

*   `src/main/java/org/arrowcast/apilink/http/SsrfBlockedException.java` *(Create)*: `RuntimeException` thrown by `SsrfValidatingDnsResolver` or `AllowedHostsInterceptor` on blocked IP/host; mapped to `UPSTREAM_ERROR` (non-retryable, sanitized message) in `ToolInvocationPipeline`.
*   `src/main/java/org/arrowcast/apilink/http/ResponseTooLargeException.java` *(Create)*: `RuntimeException` thrown by `BoundedStreamReader` when stream exceeds `maxResponseReadBytes`; mapped to `RESPONSE_TOO_LARGE` in `ToolInvocationPipeline`.
*   `src/main/java/org/arrowcast/apilink/http/SsrfIpValidator.java` *(Create)*: Pure IPv4/IPv6/IPv4-mapped IPv6/NAT64 CIDR validator with `local`-profile loopback-only allowance flag.
*   `src/main/java/org/arrowcast/apilink/http/SsrfValidatingDnsResolver.java` *(Create)*: Stateless Apache HttpClient 5 `DnsResolver` validating every resolved `InetAddress` via `SsrfIpValidator` at socket connect time.
*   `src/main/java/org/arrowcast/apilink/http/AllowedHostsInterceptor.java` *(Create)*: Per-service `ClientHttpRequestInterceptor` validating request scheme (`https` outside `local`), rejecting raw IP literals outside `local`, and enforcing target hostname membership in `service.allowed-hosts`.
*   `src/main/java/org/arrowcast/apilink/http/BoundedStreamReader.java` *(Create)*: Reads `InputStream` up to `maxResponseReadBytes` (`1 MiB = 1,048,576` bytes default) and aborts immediately with `ResponseTooLargeException`.
*   `src/main/java/org/arrowcast/apilink/http/SharedHttpClientConfig.java` *(Create)*: Configures two dedicated `CloseableHttpClient` beans (`oauthHttpClient`: `maxConnTotal=20, maxConnPerRoute=10`, `3s` connect via `ConnectionConfig`, `7s` read; `openApiHttpClient`: `maxConnTotal=64, maxConnPerRoute=16`, per-service `connect-timeout-ms` via `PoolingHttpClientConnectionManagerBuilder.setConnectionConfigResolver(HttpRoute -> ConnectionConfig)` falling back to `defaults.connectTimeoutMs`, `30s` idle eviction), both sharing stateless `SsrfValidatingDnsResolver` with `disableRedirectHandling()`, `disableAutomaticRetries()`, and `disableContentCompression()`. Exposes per-service `RestClient` factories for both OpenAPI and OAuth 2.0, each attaching `AllowedHostsInterceptor` and `HttpComponentsClientHttpRequestFactory.setReadTimeout(...)`.
*   `src/test/java/org/arrowcast/apilink/http/SsrfIpValidatorTest.java` *(Create)*: Unit tests covering all blocked IPv4/IPv6/NAT64/IPv4-mapped (`::ffff:169.254.170.2`) ranges and `local` loopback rules.
*   `src/test/java/org/arrowcast/apilink/http/SsrfValidatingDnsResolverTest.java` *(Create)*: Unit tests verifying DNS-rebinding rejection.
*   `src/test/java/org/arrowcast/apilink/http/SharedHttpClientConfigTest.java` *(Create)*: Verifies disabled redirects, disabled automatic retries, disabled auto-decompression, per-service `AllowedHostsInterceptor` isolation, per-service connect/read timeout wiring, and `RestClient.exchange(...)` streaming into `BoundedStreamReader`.
*   `src/test/java/org/arrowcast/apilink/http/BoundedStreamReaderTest.java` *(Create)*: Verifies exact `1,048,576`-byte (`1 MiB`) boundary pass and `1,048,577`-byte abort.
*   **Phase 2 Exit Checkpoint:** `./mvnw test -Dtest='*Ssrf*,SharedHttpClientConfigTest,BoundedStreamReaderTest'` passes with zero failures.

#### Phase 3 — Conditional PostgreSQL OAuth 2.0 Token Vault, Setup Flow & Base Security (`oauth`, `security`)

*   `src/main/java/org/arrowcast/apilink/oauth/OAuthTokenRecord.java` *(Create)* and `src/main/java/org/arrowcast/apilink/oauth/PendingFlowRecord.java` *(Create)*: Immutable persistence records.
*   `src/main/java/org/arrowcast/apilink/oauth/AesGcmKeyRingTokenCipher.java` *(Create)*: `@ConditionalOnProperty(prefix = "apilink.oauth", name = "enabled", havingValue = "true")` `TokenCipher` using `AES/GCM/NoPadding`, 128-bit tag, 96-bit `SecureRandom` IV, UTF-8 canonical AAD, and versioned `keyId` lookup.
*   `src/main/java/org/arrowcast/apilink/oauth/JdbcTokenVault.java` *(Create)*: Conditional `JdbcClient` repository supporting `findToken`, `saveRefreshedToken` (`WHERE owner_id = :o AND service_id = :s AND version = :v`), `markReauthRequired`, `upsertInitialToken`, `insertPendingFlow` (with inline expired-row purge), `consumeLaunchTicket` (`UPDATE ... RETURNING`), and `consumePendingState` (`DELETE ... RETURNING`).
*   `src/main/java/org/arrowcast/apilink/oauth/OAuth2TokenClient.java` *(Create)*: Conditional RFC 6749 code-exchange and refresh client over per-service OAuth `RestClient` (`3s` connect + `7s` read = `10s` combined budget, `Accept: application/json`, `client_secret_basic`/`client_secret_post`/`none`, `extra-token-params`, parsing `refresh_token_expires_in`/`x_refresh_token_expires_in`, classifying permanent vs transient errors).
*   `src/main/java/org/arrowcast/apilink/oauth/OAuth2TokenCoordinator.java` *(Create)*: Conditional `SmartLifecycle` (`phase = Integer.MAX_VALUE - 1000`, `Phaser` drain), lock-free valid-token read, per-key `ReentrantLock` with `tryLock(10s)`, Tx 1 / HTTP / Tx 2 CAS (3 retries: 100ms/200ms/400ms), 30s per-token-epoch `401` force-refresh cooldown, `REAUTH_REQUIRED` circuit breaker, and `AuditLogger` emission (`OAUTH_REFRESH_FAILED`, `OAUTH_REAUTH_REQUIRED`).
*   `src/main/java/org/arrowcast/apilink/oauth/CompositeCredentialProvider.java` *(Create)*: Always-on `CredentialProvider` serving `static-header` directly and delegating `oauth2-authorization-code` to optional `ObjectProvider<OAuth2TokenCoordinator>`.
*   `src/main/java/org/arrowcast/apilink/oauth/OAuthQueryScrubbingFilter.java` *(Create)*: Conditional servlet filter registered via `FilterRegistrationBean` at `Ordered.HIGHEST_PRECEDENCE + 5` on `/oauth/*`, stripping query strings from `/oauth/**` request/MDC logs.
*   `src/main/java/org/arrowcast/apilink/oauth/OAuthEndpointRateLimitFilter.java` *(Create)*: Conditional servlet filter registered via `FilterRegistrationBean` at `Ordered.HIGHEST_PRECEDENCE + 10` on `/oauth/launch/*` and `/oauth/*/callback`, enforcing `public-endpoint-requests-per-minute` per `request.getRemoteAddr()` (resolved via `server.forward-headers-strategy: native` behind ALB) using a synchronized fixed-capacity LRU map (`maxEntries = 10_000`) of Bucket4j buckets, returning `429` + `Retry-After`.
*   `src/main/java/org/arrowcast/apilink/oauth/OAuth2SetupController.java` *(Create)*: Conditional controller implementing `POST /admin/oauth/{serviceId}/start`, `GET /oauth/launch/{ticket}`, and `GET /oauth/{serviceId}/callback` (per-service cookie `Path=/oauth/{serviceId}/callback`, RFC 6749 `?error=` handling, `Cache-Control: no-store`, `Referrer-Policy: no-referrer`, and `AuditLogger` events `OAUTH_LINK_STARTED`/`OAUTH_LINK_COMPLETED`/`OAUTH_LINK_FAILED`).
*   `src/main/java/org/arrowcast/apilink/security/SecurityConfig.java` *(Create)*: Configures stateless Spring Security (`SessionCreationPolicy.STATELESS`, CSRF/HTTP Basic/Form Login disabled, `AuthenticationEntryPoint`/`AccessDeniedHandler` emitting `AUTH_REJECTED` via `AuditLogger` and returning `401` + `WWW-Authenticate: Bearer` or `403`): `@Order(1)` `/mcp/**` (all methods, constant-time SHA-256-normalized `mcp-bearer-tokens`), `@Order(2)` `/admin/oauth/**` (constant-time `admin-bearer-tokens`), and `@Order(3)` catch-all (`permitAll()` for `/oauth/launch/*`, `/oauth/*/callback`, and `org.springframework.boot.security.autoconfigure.actuate.web.servlet.EndpointRequest.toAnyEndpoint()` on management port `8081`; `.anyRequest().denyAll()` for all other routes including `/actuator/**` on port `8080`). Created in Phase 3 so `OAuth2SetupFlowIT` exercises real security chains immediately.
*   `src/test/java/org/arrowcast/apilink/support/MockUpstreamServer.java` *(Create)*: Reusable JDK `HttpServer`-based parameterized mock OAuth 2.0 IdP + OpenAPI server (supports rotating refresh tokens, omitted refresh tokens, `invalid_grant`, `5xx`, `401`, `429`, `204`, oversized responses, PII payloads).
*   `src/test/java/org/arrowcast/apilink/oauth/AesGcmKeyRingTokenCipherTest.java` *(Create)*
*   `src/test/java/org/arrowcast/apilink/oauth/CompositeCredentialProviderTest.java` *(Create)*
*   `src/test/java/org/arrowcast/apilink/oauth/OAuth2TokenCoordinatorIT.java` *(Create)*: Testcontainers PostgreSQL IT (pre-seeded with valid config properties) verifying concurrent refresh coalescing, omitted vs rotating refresh token, `invalid_grant` → `REAUTH_REQUIRED`, transient `5xx` non-mutation, `401` cooldown, and `SmartLifecycle` drain.
*   `src/test/java/org/arrowcast/apilink/oauth/OAuth2SetupFlowIT.java` *(Create)*: MockMvc + Testcontainers IT (pre-seeded with valid `shop` spec + SHA-256 and distinct >= 32-char tokens) verifying CUJ 1, parallel-tab cookie isolation, cookie mismatch `403`, replay/expired ticket `403`, `?error=access_denied`, IP rate limit `429`, runtime vs admin token separation, port `8080` `/actuator/prometheus` `403`, and zero query-string secret leakage.
*   **Phase 3 Exit Checkpoint:** `./mvnw verify -Dtest='AesGcmKeyRingTokenCipherTest,CompositeCredentialProviderTest' -Dit.test='OAuth2TokenCoordinatorIT,OAuth2SetupFlowIT'` passes with zero failures.

#### Phase 4 — Pure Jackson 3 OpenAPI 3.x Compiler & Connector (`connector.openapi`)

*   `src/main/java/org/arrowcast/apilink/connector/openapi/OpenApiParameterSpec.java` *(Create)*: `record OpenApiParameterSpec(String name, String location, boolean required, Map<String, Object> schema)`.
*   `src/main/java/org/arrowcast/apilink/connector/openapi/OpenApiOperationSpec.java` *(Create)*: Immutable record holding compiled tool metadata (`toolName`, `serviceId`, `description`, `httpMethod`, `pathTemplate`, `actionType`, `parameters`, `requestBodyContentType`, `requestBodyRequired`, `inputJsonSchema`).
*   `src/main/java/org/arrowcast/apilink/connector/openapi/SelectiveSchemaCompactor.java` *(Create)*: Pure Jackson 3 `JsonNode` `$ref` resolver (`maxDepth = 8`, cycle fallback `{"type": "object"}`, `allOf` merge, OAS 3.1 type-array normalization, local-only `#/` enforcement, stripping `examples`/`externalDocs`, description truncation).
*   `src/main/java/org/arrowcast/apilink/connector/openapi/OpenApiCatalogLoader.java` *(Create)*: Startup loader verifying `spec-sha256`, parsing via Jackson 3 `YAMLMapper`, matching explicit `operation-ids`, classifying `ActionType` (hard-failing boot on `DELETE` in `enabled-write-tools`/`read-overrides`, dangling IDs, tool collisions, or count > `max-tools-per-service`), generating nested `{path?, query?, headers?, body?}` schemas, logging startup summary, and releasing raw `JsonNode`.
*   `src/main/java/org/arrowcast/apilink/connector/openapi/OpenApiConnector.java` *(Create)*: OpenAPI tool catalog and HTTP executor building RFC 3986-encoded URLs against `base-url`, enforcing path/header sanitization, supporting `application/json` and `application/x-www-form-urlencoded`, extracting `upstreamRequestId` (`X-Request-Id` / `X-Correlation-Id`) and `Retry-After`, and streaming via `RestClient.exchange(...)` into `BoundedStreamReader`.
*   `src/test/resources/specs/complex-oas31-fixture.yaml` *(Create)*: `>= 2 MiB` OAS 3.1 fixture with circular `$ref`, `allOf`, `type: ["string", "null"]`, missing `operationId`, path-level inherited parameters, and `application/x-www-form-urlencoded` body.
*   `src/test/java/org/arrowcast/apilink/connector/openapi/OpenApiCatalogLoaderTest.java` *(Create)*: Verifies SHA-256 mismatch, non-local `$ref` rejection, `DELETE` boot ban, dangling ID rejection, circular `$ref` compaction under `-Xmx512m`, and `POST`-as-`READ` override warning.
*   `src/test/java/org/arrowcast/apilink/connector/openapi/OpenApiConnectorTest.java` *(Create)*: Verifies path-traversal rejection, forbidden/hop-by-hop header rejection, ignored spec `servers:`, `application/x-www-form-urlencoded` encoding, `429` + `Retry-After` parsing, and `1 MiB` stream cap.
*   **Phase 4 Exit Checkpoint:** `./mvnw test -Dtest='OpenApiCatalogLoaderTest,OpenApiConnectorTest' -DargLine='-Xmx512m'` exits `0` with zero failures.

#### Phase 5 — Gateway Pipeline, Redaction, MCP Security Filters & Stateless MCP Adapter (`gateway`, `security`, `mcp`, `local`)

*   `src/main/java/org/arrowcast/apilink/gateway/InvocationResult.java` *(Create)*: `sealed interface InvocationResult permits Completed, Denied` with `record Completed(String jsonBody, boolean truncated, int redactionCount)` and `record Denied(ApiLinkException.ErrorCode code, String message, boolean retryable, Long retryAfterSeconds)`.
*   `src/main/java/org/arrowcast/apilink/gateway/Bucket4jRateLimiter.java` *(Create)*: `RateLimiter` implementation with per-service read bucket and atomic multi-bandwidth write bucket (minute + hourly).
*   `src/main/java/org/arrowcast/apilink/gateway/JsonTruncator.java` *(Create)*: Structural Jackson 3 `JsonNode` truncator targeting `max-response-return-bytes` (`24 KiB = 24,576` bytes default, reserving 10% headroom inside the cap for wrapper/redaction expansion), standard wrapper `{data, truncated, returnedCount, totalCount, hint}`, and `RESPONSE_TOO_LARGE` for non-truncatable objects.
*   `src/main/java/org/arrowcast/apilink/gateway/PiiRedactor.java` *(Create)*: Recursive Jackson 3 `JsonNode` tree walker (max depth 64) redacting case-insensitive `field-names` (string and non-string values), object keys, and string leaves via compiled Google RE2J built-in (`email`, `phone`, `jwt`, `bearer`) + custom patterns.
*   `src/main/java/org/arrowcast/apilink/gateway/ToolInvocationPipeline.java` *(Create)*: Coordinates the 7-step runtime pipeline (policy → JSON Schema validation + path/query/header injection checks → rate limit → pre-call write audit → credential resolve + `OpenApiConnector` execute + `READ`-only `401` retry-once → `204` / error-body sanitization / truncate-before-redact → post-call audit).
*   `src/main/java/org/arrowcast/apilink/security/McpRequestGuardFilter.java` *(Create)*: Non-`@Component` `OncePerRequestFilter` instantiated inside `SecurityConfig` on `/mcp/**`; enforces `Origin` allowlist (`403 Forbidden` when disallowed `Origin` header is present), reads the request stream bounded to `mcp-max-request-bytes` (`65,536` bytes including chunked requests without `Content-Length`, returning `413 Payload Too Large` on breach), wraps the request in a reusable-body `HttpServletRequestWrapper`, parses JSON-RPC `id`/`method`/`params.name`, and stores `correlationId`, `mcpRequestId`, `mcpMethod`, and `mcpToolName` as `HttpServletRequest` attributes.
*   `src/main/java/org/arrowcast/apilink/security/McpAuditFilter.java` *(Create)*: Non-`@Component` `OncePerRequestFilter` instantiated inside `SecurityConfig` after `McpRequestGuardFilter` on `/mcp/**`; when `mcpMethod == "tools/call"` and `mcpToolName` is absent from `OpenApiConnector`'s active tool set, emits `TOOL_DENIED` via `AuditLogger` without double-logging active tool calls handled by `ToolInvocationPipeline`.
*   `src/main/java/org/arrowcast/apilink/security/SecurityConfig.java` *(Modify)*: Wire `McpRequestGuardFilter` and `McpAuditFilter` (instantiated directly, not registered as global servlet filter beans) into `@Order(1)` `/mcp/**` chain after bearer authentication.
*   `src/main/java/org/arrowcast/apilink/mcp/McpToolRegistrationConfig.java` *(Create)*: Registers (1) a `McpServerCustomizer<WebMvcStatelessServerTransport.Builder>` bean configuring `.contextExtractor(ServerRequest -> McpTransportContext)` reading `correlationId`/`mcpRequestId` from `HttpServletRequest` attributes populated by `McpRequestGuardFilter`, (2) a `McpServerCustomizer<McpServer.StatelessSyncSpecification>` bean disabling SDK-level `validateToolInputs(false)` so `ToolInvocationPipeline` enforces JSON Schema validation, logs `TOOL_DENIED`, and returns standardized `INVALID_ARGUMENTS` JSON payloads, and (3) `List<McpStatelessServerFeatures.SyncToolSpecification>` from `OpenApiConnector`, building `ExecutionContext`, invoking `ToolInvocationPipeline`, and formatting standardized 6-code MCP `CallToolResult` errors (`retryAfterSeconds`).
*   `src/main/java/org/arrowcast/apilink/local/LocalMockUpstreamServer.java` *(Create)*: `@Profile("local & !prod")` bean running a loopback `127.0.0.1:18089` JDK `HttpServer` serving mock OAuth 2.0 (`/oauth/authorize` auto-redirecting `302` to `redirect_uri?code=...&state=...`, `/oauth/token`) and OpenAPI commerce endpoints so the packaged JAR local smoke test runs without external upstream services.
*   `src/test/java/org/arrowcast/apilink/gateway/PiiRedactorAndTruncatorTest.java` *(Create)*: Unit tests verifying truncate-before-redact order, `204 No Content`, non-array `RESPONSE_TOO_LARGE`, key & non-string field redaction, RE2J patterns, and ReDoS ceiling (`< 50 ms` on `10 KiB` adversarial input).
*   `src/test/java/org/arrowcast/apilink/mcp/McpEndToEndIT.java` *(Create)*: Full E2E test over `POST /mcp` (`Accept: application/json, text/event-stream`) covering CUJ 2 & CUJ 3 (`tools/list`, `tools/call`, unknown-tool `TOOL_DENIED` audit log, `RATE_LIMITED`, `INVALID_ARGUMENTS`, `REAUTH_REQUIRED`, `RESPONSE_TOO_LARGE`, `REDACTION_FAILED`, `UPSTREAM_ERROR`, admin-token-rejected-on-`/mcp` `401`, `Origin` `403` & `64 KiB` body `413` rejection, and `static-header` tool execution).
*   **Phase 5 Exit Checkpoint:** `./mvnw verify` executes all unit tests and all `*IT.java` integration tests with zero failures.

#### Phase 6 — Repository Documentation & Contributor Onboarding Alignment

*   `README.md` *(Modify)*: Update title, Maven coordinates (`io.github.agrosu:api-link`), package paths (`io.github.agrosu.apilink`), `apilink.*` YAML example (removing `openlink.llm`), architecture diagram, conditional PostgreSQL note, v0.2 approval-gate status, `skills/api-link/SKILL.md` link, and local Docker Compose + `curl` verification guide.
*   `AGENTS.md` *(Modify)*: Update package/project name to ApiLink, link `skills/api-link/SKILL.md` (referencing its Core Engineering & Hygiene Baseline), and update test command to `./mvnw verify`.
*   `skills/open-link/SKILL.md` *(Delete)*
*   `skills/api-link/SKILL.md` *(Create)*: Split guardrails into (1) **The Core Engineering & Hygiene Baseline** (Immutability & Constructor Injection; Explicit Timeouts & Error Boundaries; Deterministic Isolated Tests; Structured Logging Hygiene; Lean Dependency & Boot 4.x Discipline; Scoped Diffs & Repo Hygiene) and (2) **Security & Gateway Guardrails** (Secrets Hygiene; Fail-Closed Governance; Untrusted Upstream Data; Redaction Boundaries), with updated `./mvnw verify` and ApiLink coordinates.
*   `skills/egm/README.md` *(Modify)*: Update legacy `Open_Link` title reference to `ApiLink`.
*   `HELP.md` *(Delete)*: Remove unused Spring Initializr boilerplate.
*   **Phase 6 Exit Checkpoint:** Run `./mvnw verify` and run the `egm-docs` (`drift`) audit against `docs/designs/`, `README.md`, `AGENTS.md`, and `skills/api-link/SKILL.md` to confirm zero doc-vs-code drift.

### Verification Plan

*   **Phase 0 Dependency & Pure-Jackson-3 Check:**
    ```bash
    ./mvnw dependency:tree -Dscope=runtime | grep -E "com\.fasterxml\.jackson|json-schema-validator|testcontainers|mcp-core"
    ./mvnw clean compile
    ```
    Confirm zero `com.fasterxml.jackson.core:jackson-core`, `jackson-databind`, or `jackson-dataformat-*` artifacts in runtime scope (`com.fasterxml.jackson.core:jackson-annotations` is expected by Jackson 3), `com.networknt:json-schema-validator:3.0.8` resolved against Jackson 3 (`tools.jackson.*`), and Java 21 compilation (`javac [release 21]`).
*   **Full Unit & Integration Verification (Surefire + Failsafe + Testcontainers PostgreSQL):**
    ```bash
    ./mvnw verify
    ```
    Confirm all unit tests (`*Test.java`) and all Testcontainers ITs (`ApiLinkContextLoadIT`, `OAuth2TokenCoordinatorIT`, `OAuth2SetupFlowIT`, `McpEndToEndIT`) execute and pass with zero failures.
*   **Memory & ReDoS Regression Check:**
    ```bash
    ./mvnw test -Dtest=OpenApiCatalogLoaderTest,PiiRedactorAndTruncatorTest -DargLine="-Xmx512m"
    ```
    Confirm the `>= 2 MiB` OAS 3.1 fixture loads with exit code `0` (zero `OutOfMemoryError`) under `512 MiB` heap and `PiiRedactorAndTruncatorTest` completes the `10 KiB` adversarial ReDoS input in `< 50 ms`.
*   **Packaged Executable JAR & Local E2E Smoke Test:**
    ```bash
    docker compose up -d --wait
    ./mvnw clean package -DskipTests
    java -XX:MaxRAMPercentage=65.0 -jar target/api-link-0.0.1-SNAPSHOT.jar --spring.profiles.active=local
    ```
    In a second terminal (using the fixed non-secret local dev tokens from `application-local.yaml`):
    ```bash
    export APILINK_ADMIN_TOKEN="local-admin-token-0123456789abcdef0123456789abcd"
    export APILINK_MCP_TOKEN="local-mcp-token-0123456789abcdef0123456789abcdef"

    # 1. Management readiness UP on :8081; /actuator/prometheus blocked (403) on :8080
    curl -sf http://127.0.0.1:8081/actuator/health/readiness | grep -q '"status":"UP"'
    test "$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8080/actuator/prometheus)" = "403"

    # 2. CUJ 1 OAuth link against LocalMockUpstreamServer (127.0.0.1:18089 auto-redirects consent)
    LAUNCH_URL="$(curl -sf -X POST -H "Authorization: Bearer $APILINK_ADMIN_TOKEN" \
      http://127.0.0.1:8080/admin/oauth/shop/start | sed -n 's/.*"launchUrl":"\([^"]*\)".*/\1/p')"
    curl -sfL -c /tmp/apilink_cookies.txt -b /tmp/apilink_cookies.txt "$LAUNCH_URL" >/dev/null
    rm -f /tmp/apilink_cookies.txt

    # 3. CUJ 2 MCP tools/list & tools/call (requires both Accept media types for Streamable HTTP)
    curl -sf -X POST http://127.0.0.1:8080/mcp \
      -H "Authorization: Bearer $APILINK_MCP_TOKEN" \
      -H "Content-Type: application/json" \
      -H "Accept: application/json, text/event-stream" \
      -d '{"jsonrpc":"2.0","id":"1","method":"tools/list","params":{}}' | grep -q 'shop__listOrders'
    curl -sf -X POST http://127.0.0.1:8080/mcp \
      -H "Authorization: Bearer $APILINK_MCP_TOKEN" \
      -H "Content-Type: application/json" \
      -H "Accept: application/json, text/event-stream" \
      -d '{"jsonrpc":"2.0","id":"2","method":"tools/call","params":{"name":"shop__listOrders","arguments":{}}}' | grep -q '\[REDACTED\]'
    ```
    Confirm `stdout` contains single-line ECS JSON `TOOL_RESULT` records with zero bearer tokens or OAuth query strings.
*   **Doc-vs-Code Drift Audit:** Audit `docs/designs/`, `README.md`, `AGENTS.md`, and `skills/api-link/SKILL.md` against the implemented codebase once implementation finishes.

--------------------------------------------------------------------------------

*Drafted and refined with EGM*
