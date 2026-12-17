# ApiLink

**ApiLink** (`org.arrowcast:api-link`, package `org.arrowcast.apilink`) is a self-hosted, vendor-agnostic **Stateless MCP Security Gateway** for **OpenAPI 3.0 / 3.1** services with **conditional stateful OAuth 2.0 token vaulting**.

Sitting between an external MCP client / AI agent (which owns its own LLM provider keys) and downstream business APIs, ApiLink compiles SHA-256-pinned local OpenAPI specifications into collision-free MCP tools while enforcing **fail-closed authorization**, **JSON Schema input validation**, **SSRF hardening**, **per-service read quotas & atomic multi-bandwidth write budgets**, **truncate-before-redact linear-time PII redaction (Google RE2J)**, and **structured ECS audit logging**.

> **Status:** v0.2 implemented. Human-in-the-loop approval gates for mutating actions are planned for a future release; `DELETE` operations remain hard-banned at boot and `POST`/`PUT`/`PATCH` mutations require explicit opt-in via `expose.enabled-write-tools`.

---

## Architecture

```mermaid
flowchart LR
    Client["MCP Client / Agent<br/>(owns LLM keys)"] -->|"POST /mcp (Bearer + Origin/64KB Guard)"| MCP["Stateless MCP Adapter<br/>(Spring AI 2.1 WebMVC)"]
    Admin["Operator / Setup CLI"] -->|"POST /admin/oauth/{id}/start<br/>POST /admin/oauth/rotate-keys"| OAuthCtrl["Headless OAuth 2.0 Setup & Key Rotation<br/>(Browser-Bound PKCE)"]

    subgraph Gateway["ApiLink Gateway (org.arrowcast.apilink)"]
        Pipe["ToolInvocationPipeline<br/>(Policy -> Schema -> RateLimit -> Truncate -> RE2J Redact -> ECS Audit)"]
        Creds["CompositeCredentialProvider<br/>(static-header or OAuth2TokenCoordinator)"]
        Conn["OpenApiConnector<br/>(Pure Jackson 3 Compiler + SSRF HttpClient 5)"]
    end

    MCP --> Pipe --> Creds
    Pipe --> Conn
    OAuthCtrl --> Vault[("PostgreSQL 16 Token Vault<br/>AES-256-GCM + Flyway<br/>(Conditional: apilink.oauth.enabled=true)")]
    Creds --> Vault
    Conn -->|"HTTPS + AllowedHosts + 1 MB Stream Cap"| API["External OpenAPI 3.x Service"]
    OAuthCtrl -->|"Dedicated OAuth HttpClient 5"| IdP["Upstream OAuth 2.0 IdP"]
```

### Conditional PostgreSQL Footprint

- **Static-Header Only (`apilink.oauth.enabled=false`, default):** `OAuthAutoConfigurationImportFilter` suppresses Spring Boot JDBC, DataSource, and Flyway auto-configurations so ApiLink boots with **zero database dependencies**.
- **OAuth 2.0 Enabled (`apilink.oauth.enabled=true`):** Activates HikariCP, Flyway migrations (`V1__init_oauth_vault.sql`, `V2__pending_flows_pk_and_cleanup.sql`), `AesGcmKeyRingTokenCipher`, `JdbcTokenVault`, `OAuth2TokenCoordinator`, and `OAuth2SetupController` (including `POST /admin/oauth/rotate-keys` for active-key batch re-encryption), and automatically appends `db` to `/actuator/health/readiness` on management port `8081`.

---

## Key Capabilities (v0.2)

- **Pinned Local OpenAPI 3.0 / 3.1 Compilation:** Parses YAML/JSON specs directly via Spring Boot 4.2's Jackson 3 `YAMLMapper`, verifies `spec-sha256` at boot, rejects non-local `$ref` pointers, compacts schemas selectively for allowlisted operations (preserving bounded multi-branch `oneOf`/`anyOf` unions up to 8 branches with `discriminator.propertyName`), and exposes nested collision-free `{path?, query?, headers?, body?}` MCP input schemas.
- **Explicit Governance & Fail-Closed Defaults:** Hard-bans `DELETE` at boot; exposes `POST`/`PUT`/`PATCH` mutations only when explicitly opted in via `expose.enabled-write-tools` (with explicit `POST`-as-`READ` overrides logged `WARN`); validates arguments with `com.networknt:json-schema-validator`; separates strict path-traversal rejection from RFC 3986 query percent-encoding so legitimate query values (`@`, `/`, `?`, `#`) work safely.
- **Two Dedicated SSRF-Hardened Apache HttpClient 5 Pools:** Separate OAuth 2.0 and OpenAPI pools sharing stateless `SsrfValidatingDnsResolver`, `AllowedHostsInterceptor`, disabled redirects/retries/decompression, and `BoundedStreamReader` (`1 MiB` hard cap).
- **Bounded Rate Limits & Multi-Owner OAuth Hardening:** Caffeine-backed Bucket4j per-service read buckets (`60/min`) and atomic multi-bandwidth write buckets (`5/min` + `30/hour`), 256-stripe OAuth refresh locks, version-gated CAS `REAUTH_REQUIRED` transitions, cookie-bound OAuth error-callback cleanup, and admin key-rotation (`POST /admin/oauth/rotate-keys`).
- **Truncate-Before-Redact PII Protection:** Structurally truncates oversized arrays (`24 KiB` default cap with 10% headroom, returning `{data, truncated, returnedCount, totalCount, hint, sourceField?, preservedFields?}` to keep bounded scalar pagination cursors/flags) before scanning surviving trees with linear-time Google RE2J patterns (`email`, `phone`, `jwt`, `bearer`, custom patterns) and identifier-segment `field-names` matching with configurable `exclude-field-names`.
- **Observability & Standardized MCP Errors:** Single-line ECS JSON audit logs (`TOOL_ATTEMPT`, `TOOL_RESULT`, `TOOL_DENIED`, `OAUTH_*`, `OAUTH_KEYS_ROTATED`, `AUTH_REJECTED`), Prometheus metrics on internal port `8081` (including `apilink.auth.rejected`), and standardized 6-code MCP `isError: true` payloads (`RATE_LIMITED`, `INVALID_ARGUMENTS`, `REAUTH_REQUIRED`, `RESPONSE_TOO_LARGE`, `REDACTION_FAILED`, `UPSTREAM_ERROR`).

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
      exclude-field-names: [nextPageToken, pageToken, continuationToken, cursorToken, tokenCount, maxTokens, emailVerified, phoneVerified, phoneType, authorizationsEnabled]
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

> **Security note:** Never commit real bearer tokens, OAuth client secrets, or AES encryption keys. `mcp-bearer-tokens` and `admin-bearer-tokens` must be distinct in all profiles (including `local`); outside the `local` profile, bearer tokens must also be >= 32 characters.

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
# 1. Check readiness on management port 8081 (port 8080 /actuator/** returns 403)
curl -sf http://127.0.0.1:8081/actuator/health/readiness

# 2. List compiled MCP tools
curl -sS -X POST http://127.0.0.1:8080/mcp \
  -H "Authorization: Bearer local-mcp-token-0123456789abcdef0123456789abcdef" \
  -H "Content-Type: application/json" \
  -H "Accept: application/json, text/event-stream" \
  -d '{"jsonrpc":"2.0","id":"1","method":"tools/list","params":{}}'

# 3. Start headless OAuth 2.0 link flow for 'shop' and follow launch redirect with cookie jar
LAUNCH_URL=$(curl -sS -X POST http://127.0.0.1:8080/admin/oauth/shop/start \
  -H "Authorization: Bearer local-admin-token-0123456789abcdef0123456789abcd" \
  | sed -n 's/.*"launchUrl":"\([^"]*\)".*/\1/p')
curl -sS -L -c /tmp/apilink.cookies -b /tmp/apilink.cookies "$LAUNCH_URL"

# 4. Invoke shop__listOrders and observe live PII redaction ("[REDACTED]")
curl -sS -X POST http://127.0.0.1:8080/mcp \
  -H "Authorization: Bearer local-mcp-token-0123456789abcdef0123456789abcdef" \
  -H "Content-Type: application/json" \
  -H "Accept: application/json, text/event-stream" \
  -d '{"jsonrpc":"2.0","id":"2","method":"tools/call","params":{"name":"shop__listOrders","arguments":{}}}'

# 5. (Optional) Batch re-encrypt stored OAuth tokens under active-key-id after key rotation
curl -sS -X POST http://127.0.0.1:8080/admin/oauth/rotate-keys \
  -H "Authorization: Bearer local-admin-token-0123456789abcdef0123456789abcd"

# Clean up local Postgres container when done
docker compose down
```

---

## AI-Assisted Development & Skills

- **[`AGENTS.md`](./AGENTS.md)** — Repository-level agent onboarding, quick commands, and non-negotiables.
- **[`skills/api-link/SKILL.md`](./skills/api-link/SKILL.md)** — ApiLink project guide, Core Engineering & Hygiene Baseline, security guardrails, and pre-PR checklist.
- **[`docs/local-quickstart.md`](./docs/local-quickstart.md)** — Step-by-step local startup, connecting existing OpenAPI 3.x APIs, and MCP/HTTP client setup.
- **[`docs/designs/apilink-v0.1.md`](./docs/designs/apilink-v0.1.md)** — Reviewed v0.1 architecture, security design, and implementation plan.
- **[`docs/designs/apilink-v0.2.md`](./docs/designs/apilink-v0.2.md)** — Reviewed v0.2 design & implementation plan for the first real-world OpenAPI-to-MCP connector and operator UX.

---

## License

ApiLink Core is licensed under the **[Apache License, Version 2.0](./LICENSE)** (`Apache-2.0`). 

Copyright © 2026 