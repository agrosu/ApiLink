# ApiLink

**ApiLink** (`org.arrowcast:api-link`, package `org.arrowcast.apilink`) is a self-hosted, vendor-agnostic **Stateless MCP Security Gateway** for **OpenAPI 3.0 / 3.1** services with **conditional stateful OAuth 2.0 token vaulting**.

Sitting between an external MCP client / AI agent (which owns its own LLM provider keys) and downstream business APIs, ApiLink compiles SHA-256-pinned local OpenAPI specifications into collision-free MCP tools while enforcing **fail-closed authorization**, **JSON Schema input validation**, **SSRF hardening**, **per-service read quotas & atomic multi-bandwidth write budgets**, **truncate-before-redact linear-time PII redaction (Google RE2J)**, and **structured ECS audit logging**.

> **Status:** v0.2 implemented & verified (all Stage A hardening + Stage B Phases 1–4 complete). Human-in-the-loop approval gates for mutating actions are planned for v0.3+; `DELETE` operations remain hard-banned at boot and `POST`/`PUT`/`PATCH` mutations require explicit opt-in via `expose.enabled-write-tools`.

---

## Architecture

```mermaid
flowchart LR
    Client["MCP Client / Agent<br/>(owns LLM keys)"] -->|"POST/OPTIONS /mcp (Opt-In CORS + Bearer + Guard)"| MCP["Stateless MCP Adapter<br/>(Spring AI 2.1 WebMVC)"]
    Admin["Operator / CI"] -->|"/admin/services<br/>/admin/oauth/** (start, status, unlink, rotate-keys)"| AdminCtrl["Admin Introspection & OAuth Lifecycle<br/>(Browser-Bound PKCE)"]

    subgraph Gateway["ApiLink Gateway (org.arrowcast.apilink)"]
        Pipe["ToolInvocationPipeline<br/>(Policy -> Schema -> RateLimit -> Project -> Truncate -> RE2J Redact -> Audit)"]
        Creds["CompositeCredentialProvider<br/>(static-header, client-credentials, or OAuth2TokenCoordinator)"]
        Conn["OpenApiConnector<br/>(Pure Jackson 3 Compiler + SSRF HttpClient 5)"]
    end

    MCP --> Pipe --> Creds
    Pipe --> Conn
    AdminCtrl --> Vault[("PostgreSQL 16 Token Vault<br/>AES-256-GCM + Flyway<br/>(Conditional: apilink.oauth.enabled=true)")]
    Creds --> Vault
    Conn -->|"HTTPS + AllowedHosts + 1 MB Stream Cap"| API["External OpenAPI 3.x Service"]
    AdminCtrl -->|"Dedicated OAuth HttpClient 5"| IdP["Upstream OAuth 2.0 IdP"]
    Creds -->|"Dedicated OAuth HttpClient 5 (M2M)"| IdP
```

### Conditional PostgreSQL Footprint

- **Zero-DB Mode (`apilink.oauth.enabled=false`, default):** `OAuthAutoConfigurationImportFilter` suppresses Spring Boot JDBC, DataSource, and Flyway auto-configurations so ApiLink boots with **zero database dependencies**—supporting `static-header`, `oauth2-client-credentials` (RFC 6749 §4.4 M2M with bounded Caffeine token caching), and always-on `GET /admin/services`.
- **OAuth 2.0 Authorization Code Enabled (`apilink.oauth.enabled=true`):** Activates HikariCP, Flyway migrations (`V1__init_oauth_vault.sql`, `V2__pending_flows_pk_and_cleanup.sql`), `AesGcmKeyRingTokenCipher`, `JdbcTokenVault`, `OAuth2TokenCoordinator`, and `OAuth2SetupController` (`start`, ciphertext-free `GET /admin/oauth/status`, idempotent `DELETE /admin/oauth/{serviceId}`, and `POST /admin/oauth/rotate-keys`), and automatically appends `db` to `/actuator/health/readiness` on management port `8081`.

---

## Key Capabilities (v0.2)

- **Pinned Local OpenAPI 3.0 / 3.1 Compilation:** Uses native Jackson 3 `JsonMapper` for `.json` specs (and alias/size-capped `YAMLMapper` for YAML), verifies `spec-sha256` at boot, rejects non-local `$ref` pointers, sanitizes slashed/dotted `operationId`s (with explicit `expose.tool-name-aliases` and pre-filter collision checks), supports OpenAPI query array `style: form, explode: false` comma serialization (with an `8192`-byte URI cap) and `application/*+json` request bodies, and compacts schemas selectively (preserving bounded multi-branch `oneOf`/`anyOf` unions up to 8 branches with `discriminator.propertyName`).
- **Explicit Governance, Per-Service Overrides & Fail-Closed Defaults:** Hard-bans `DELETE` at boot; exposes `POST`/`PUT`/`PATCH` mutations only via `expose.enabled-write-tools` (with `POST`-as-`READ` overrides logged `WARN`); supports static per-service `default-headers` (with safe `Accept: application/json` / `User-Agent: ApiLink/0.2` defaults and shared forbidden-header policy banning `Accept-Encoding` and auth collisions), per-service `rate-limit`, `max-response-return-bytes`, and strictly additive `pii-redaction` overrides; and validates arguments with `com.networknt:json-schema-validator`.
- **Three Vendor-Agnostic Auth Strategies & Two SSRF-Hardened HttpClient 5 Pools:** Supports `static-header`, zero-DB `oauth2-client-credentials` (Caffeine cache, single-flight refresh, `READ`-only `401` retry-once), and PostgreSQL-vaulted `oauth2-authorization-code` over separate OAuth 2.0 and OpenAPI pools sharing `SsrfValidatingDnsResolver`, `AllowedHostsInterceptor`, disabled redirects/retries/decompression, `BoundedStreamReader` (`1 MiB`), and bounded `Retry-After` / `X-Rate-Limit-Reset` `429` parsing.
- **Operator Admin Introspection & Lifecycle APIs:** Always-on `GET /admin/services` (secret-free catalog & active tools) plus conditional `GET /admin/oauth/status` (ciphertext-free SQL projection), idempotent `DELETE /admin/oauth/{serviceId}`, and `POST /admin/oauth/rotate-keys` under constant-time admin Bearer auth (`Cache-Control: no-store`, `Referrer-Policy: no-referrer`).
- **Project → Truncate → Redact Response Shaping:** Runs declarative per-tool `expose.response-projections` (`include-fields` / `exclude-fields`) before structural `JsonTruncator` (preserving depth-1/depth-2 bounded scalar-leaf pagination objects like `meta.next_token` + emitting `paginationNotice` on truncated pages) and linear-time Google RE2J `PiiRedactor` (preserving standard pagination cursors including `next_token`/`previous_token`/`pagination_token` while scanning values and redacting both `2xx` and `4xx`/`5xx` bodies).
- **Opt-In Browser-MCP CORS & Bootless CI Validation:** Pre-auth `McpCorsFilter` on `/mcp/**` strictly gated by validated `apilink.security.allowed-mcp-origins` (disabled by default; zero CORS on `/admin/**` or `/oauth/**`; duplicate-`Origin` fail-closed; bounded per-IP preflight rate limit), plus `--apilink.validate-only=true` bootless dry-run validation (zero Tomcat ports, zero DB connection, multi-service error aggregation).
- **Observability & Standardized MCP Errors:** Single-line ECS JSON audit logs (`TOOL_ATTEMPT`, `TOOL_RESULT`, `TOOL_DENIED`, `OAUTH_*`, `OAUTH_UNLINKED`, `OAUTH_KEYS_ROTATED`, `AUTH_REJECTED`), Prometheus metrics on internal port `8081` (including `apilink.auth.rejected`), and standardized 6-code MCP `isError: true` payloads (`RATE_LIMITED`, `INVALID_ARGUMENTS`, `REAUTH_REQUIRED`, `RESPONSE_TOO_LARGE`, `REDACTION_FAILED`, `UPSTREAM_ERROR`).

---

## Tech Stack

- **Java:** 21
- **Framework:** Spring Boot `4.2.0` + Spring AI `2.1.0` (Stateless WebMVC MCP Server, bounded Tomcat platform threads)
- **JSON / YAML / Schema:** Jackson 3 (`tools.jackson.*`, `jackson-dataformat-yaml:3.1.8`), `com.networknt:json-schema-validator:3.0.8`
- **HTTP / Security / Resilience:** Apache HttpClient 5 (`5.6.5`), Bucket4j (`8.23.0`), Caffeine, Google RE2J (`1.8`)
- **Conditional Persistence:** PostgreSQL 16 + Flyway (`12.11.0`) + Spring `JdbcClient`
- **Build Tool:** Maven (`org.arrowcast:api-link`, via `./mvnw`)

---

## Configuration (`apilink.*`)

Configure ApiLink via `src/main/resources/application.yaml` (strict binding with `ignoreUnknownFields = false`) and environment variables. LLM provider keys belong in your external MCP client—never inside ApiLink.

```yaml
apilink:
  schema-version: 1
  security:
    mcp-bearer-tokens:
      - ${APILINK_MCP_TOKEN}
    admin-bearer-tokens:
      - ${APILINK_ADMIN_TOKEN}
    mcp-max-request-bytes: 65536
    allowed-mcp-origins: []
  oauth:
    enabled: false # set true (+ spring.datasource.*) when any service uses oauth2-authorization-code
    public-base-url: ${APILINK_PUBLIC_BASE_URL:}
    state-ttl-seconds: 300
    public-endpoint-requests-per-minute: 30
    active-key-id: ${APILINK_ACTIVE_KEY_ID:v1}
    encryption-keys:
      v1: ${APILINK_ENCRYPTION_KEY_V1:} # Base64-encoded 32-byte AES-256 key
  defaults:
    max-tools-per-service: 25
    max-description-chars: 200
    connect-timeout-ms: 3000
    read-timeout-ms: 15000
    max-response-read-bytes: 1048576
    max-response-return-bytes: 24576
    rate-limit:
      per-instance-read-per-minute: 60
      per-instance-write-per-minute: 5
      per-instance-write-per-hour: 30
    pii-redaction:
      enabled: true
      mask: "[REDACTED]"
      field-names: [email, phone, ssn, password, secret, token, authorization]
      exclude-field-names: [nextPageToken, pageToken, continuationToken, cursorToken, next_token, previous_token, pagination_token, tokenCount, maxTokens, emailVerified, phoneVerified, phoneType, authorizationsEnabled]
      built-in-patterns: [email, phone, jwt, bearer]
      custom-re2j-patterns: {}
    audit:
      include-payloads: false # reserved for future releases; raw payloads are never logged
  services:
    shop:
      spec-path: classpath:specs/local-mock-commerce-oas30.yaml
      spec-sha256: "e1aaf788e85cc2f8d6ff5dc9e4441338c07ff3b7c5ab96a097e40bf397b723f8"
      base-url: https://api.shop.example.com
      allowed-hosts: [api.shop.example.com, auth.shop.example.com]
      connect-timeout-ms: 3000 # optional per-service override
      read-timeout-ms: 15000   # optional per-service override
      auth:
        type: oauth2-authorization-code
        authorize-url: https://auth.shop.example.com/oauth/authorize
        token-url: https://auth.shop.example.com/oauth/token
        client-id: ${SHOP_CLIENT_ID}
        client-secret: ${SHOP_CLIENT_SECRET}
        client-auth-method: client_secret_basic
        scopes: [orders.read, notes.write]
        scope-delimiter: " "
        pkce-enabled: true
        refresh-skew-seconds: 60
        extra-authorize-params: {}
        extra-token-params: {}
      expose:
        operation-ids: [listOrders, getOrder, createOrderNote]
        read-overrides: []
        enabled-write-tools: [shop__createOrderNote]
        tool-name-aliases: []           # optional: [{selector: "repos/get", alias: "getRepo"}]
        response-projections:           # optional: include-fields OR exclude-fields per tool
          shop__listOrders:
            include-fields: [items[].id, items[].status, nextPageToken]
    billing:
      spec-path: file:/etc/apilink/specs/billing-oas30.json
      spec-sha256: "<sha256-hex>"
      base-url: https://api.billing.example.com
      allowed-hosts: [api.billing.example.com, auth.billing.example.com]
      default-headers:                  # optional non-secret static headers (never Authorization/Accept-Encoding)
        Accept: application/vnd.billing+json
      max-response-return-bytes: 32768  # optional per-service override within [16384, 32768]
      rate-limit:                       # optional per-service override
        per-instance-read-per-minute: 120
      pii-redaction:                    # optional strictly additive override
        extra-field-names: [taxId]
        extra-custom-re2j-patterns:
          customerCode: "CUST-[0-9]{8}"
      auth:
        type: oauth2-client-credentials # Zero-DB M2M OAuth 2.0 (does not require apilink.oauth.enabled=true)
        token-url: https://auth.billing.example.com/oauth/token
        client-id: ${BILLING_CLIENT_ID}
        client-secret: ${BILLING_CLIENT_SECRET}
        client-auth-method: client_secret_basic
        scopes: [invoices.read]
      expose:
        operation-ids: [listInvoices]
    inventory:
      spec-path: file:/etc/apilink/specs/inventory-v1.yaml
      spec-sha256: "<sha256-hex>"
      base-url: https://api.inventory.example.com
      allowed-hosts: [api.inventory.example.com]
      auth:
        type: static-header
        header-name: Authorization
        header-prefix: "Bearer "
        value: ${INVENTORY_API_TOKEN}
      expose:
        operation-ids: [listStock]
```

> **Security note:** Never commit real bearer tokens, OAuth client secrets, or AES encryption keys. `mcp-bearer-tokens` and `admin-bearer-tokens` must be distinct in all profiles (including `local`); outside the `local` profile, bearer tokens must also be >= 32 characters. Opt-in browser CORS (`allowed-mcp-origins`) is intended for local loopback (`http://127.0.0.1:<port>`) or explicitly trusted single-owner origins; public multi-user web apps should front `/mcp` with a Backend-for-Frontend (BFF) proxy holding `APILINK_MCP_TOKEN`.

---

## Local Verification Guide (Docker Compose + `curl`)

> For a complete walkthrough covering local startup (with or without Docker), connecting an existing OpenAPI 3.x API, and configuring MCP/AI or HTTP API clients, see **[`docs/local-quickstart.md`](./docs/local-quickstart.md)**.

### Prerequisites

- **JDK 21+**
- **Docker** (for Testcontainers PostgreSQL ITs and local `docker-compose.yml`)

### 1. Run Full Unit & Integration Test Suite

```bash
./mvnw verify
```

### 2. Build & Run Locally with PostgreSQL + Built-in Mock Upstream

```bash
# Start local PostgreSQL 16 (127.0.0.1:5432, db/user/pass = apilink)
docker compose up -d postgres

# Build executable JAR and run under local profile (starts LocalMockUpstreamServer on 127.0.0.1:18089)
./mvnw -DskipTests clean package
java -jar target/api-link-0.2.0-SNAPSHOT.jar --spring.profiles.active=local
```

### 3. Verify Health, OAuth 2.0 Linking, Key Rotation & Stateless MCP Calls

```bash
# 1. Bootless dry-run config & OpenAPI validation (no DB or free ports required)
java -jar target/api-link-0.2.0-SNAPSHOT.jar --spring.profiles.active=local --apilink.validate-only=true

# 2. Check readiness on management port 8081 (port 8080 /actuator/** returns 403)
curl -sf http://127.0.0.1:8081/actuator/health/readiness

# 3. Inspect compiled services & OAuth vault status via admin APIs
curl -sS http://127.0.0.1:8080/admin/services \
  -H "Authorization: Bearer local-admin-token-0123456789abcdef0123456789abcd"
curl -sS http://127.0.0.1:8080/admin/oauth/status \
  -H "Authorization: Bearer local-admin-token-0123456789abcdef0123456789abcd"

# 4. List compiled MCP tools
curl -sS -X POST http://127.0.0.1:8080/mcp \
  -H "Authorization: Bearer local-mcp-token-0123456789abcdef0123456789abcdef" \
  -H "Content-Type: application/json" \
  -H "Accept: application/json, text/event-stream" \
  -d '{"jsonrpc":"2.0","id":"1","method":"tools/list","params":{}}'

# 5. Start headless OAuth 2.0 link flow for 'shop' and follow launch redirect with cookie jar
LAUNCH_URL=$(curl -sS -X POST http://127.0.0.1:8080/admin/oauth/shop/start \
  -H "Authorization: Bearer local-admin-token-0123456789abcdef0123456789abcd" \
  | sed -n 's/.*"launchUrl":"\([^"]*\)".*/\1/p')
curl -sS -L -c /tmp/apilink.cookies -b /tmp/apilink.cookies "$LAUNCH_URL"

# 6. Invoke shop__listOrders and observe live PII redaction ("[REDACTED]")
curl -sS -X POST http://127.0.0.1:8080/mcp \
  -H "Authorization: Bearer local-mcp-token-0123456789abcdef0123456789abcdef" \
  -H "Content-Type: application/json" \
  -H "Accept: application/json, text/event-stream" \
  -d '{"jsonrpc":"2.0","id":"2","method":"tools/call","params":{"name":"shop__listOrders","arguments":{}}}'

# 7. (Optional) Rotate OAuth encryption keys or unlink a service
curl -sS -X POST http://127.0.0.1:8080/admin/oauth/rotate-keys \
  -H "Authorization: Bearer local-admin-token-0123456789abcdef0123456789abcd"
curl -sS -X DELETE http://127.0.0.1:8080/admin/oauth/shop \
  -H "Authorization: Bearer local-admin-token-0123456789abcdef0123456789abcd"

# Clean up local Postgres container when done
docker compose down
```

---

## Design Documents & Developer Guides

| Document | Date | Author | Components | Description |
| :--- | :--- | :--- | :--- | :--- |
| **[ApiLink v0.1 — Vendor-Agnostic Stateful OAuth 2.0 & OpenAPI 3.x MCP Security Gateway](./docs/designs/apilink-v0.1.md)** | 2026-11-29 | ag | `mcp`, `oauth`, `connector.openapi`, `gateway`, `http`, `security`, `config`, `spi` | Architecture and implementation plan for the v0.1 self-hosted MCP proxy and conditional PostgreSQL OAuth 2.0 Token Vault on Java 21 and Spring Boot 4.2.0. |
| **[ApiLink v0.2 — First Real-World OpenAPI-to-MCP Connector & Operator UX](./docs/designs/apilink-v0.2.md)** | 2026-12-17 | ag | `oauth`, `admin`, `connector.openapi`, `gateway`, `security`, `config`, `http` | Consolidates the merged v0.2 hardening baseline and specifies zero-DB `oauth2-client-credentials`, operator admin lifecycle/introspection APIs, OpenAPI `JsonMapper` + `explode: false` query arrays + `operationId` aliases + `+json` bodies, per-service `default-headers` & overrides, nested pagination preservation + `response-projections`, bounded `X-Rate-Limit-Reset` 429 fallback, opt-in fail-closed `/mcp` CORS, and bootless `--apilink.validate-only=true` validation. |

- **[`docs/local-quickstart.md`](./docs/local-quickstart.md)** — Step-by-step local startup, connecting existing OpenAPI 3.x APIs, and MCP/HTTP client setup.
- **[`AGENTS.md`](./AGENTS.md)** — Repository-level agent onboarding, quick commands, and non-negotiables.
- **[`skills/api-link/SKILL.md`](./skills/api-link/SKILL.md)** — ApiLink project guide, Core Engineering & Hygiene Baseline, security guardrails, and pre-PR checklist.

---

## License

ApiLink Core is licensed under the **[Apache License, Version 2.0](./LICENSE)** (`Apache-2.0`). 

Copyright © 2026 