# ApiLink

**ApiLink** (`io.github.agrosu:apilink-core` & `apilink-server`, package `io.github.agrosu.apilink`) is a self-hosted **MCP Security Gateway** for **OpenAPI 3.0 / 3.1** APIs.

Put ApiLink in front of your REST APIs so AI agents / MCP clients (which own their own LLM keys) can call approved endpoints safely. ApiLink compiles local, SHA-256-pinned OpenAPI specs into MCP tools while keeping API keys, OAuth 2.0 tokens, and sensitive fields out of the model's reach—enforcing JSON Schema input validation, SSRF host pinning, per-service read/write rate limits, PII redaction, and structured ECS audit logs.

> **Status:** `v0.6.0` — multi-module Maven build (`apilink-core` plain library JAR published to GitHub Packages + `apilink-server` standalone runnable gateway) on Java 25 with the v0.3 proactive OAuth 2.0 refresh baseline. `DELETE` operations are banned at boot, and `POST`/`PUT`/`PATCH` tools require explicit opt-in via `expose.enabled-write-tools`.

---

## Quickstart: Plug In an OpenAPI Spec + API Key (Zero Docker / Zero DB)

When your APIs use API keys (`static-header`) or M2M client credentials (`oauth2-client-credentials`), ApiLink runs with **no Docker and no database**.

### Prerequisites

- **JDK 25+** (`./mvnw` is included; no global Maven install required)

### 1. Save your OpenAPI spec locally and compute its SHA-256

Save your OpenAPI `3.0` or `3.1` `.json` / `.yaml` file locally (for example `./my-api.json`):

```bash
# macOS
shasum -a 256 ./my-api.json

# Linux
sha256sum ./my-api.json
```

### 2. Create a minimal `local-services.yaml`

Only the required fields are shown below (all defaults live in [`src/main/resources/application.yaml`](./apilink-server/src/main/resources/application.yaml)):

```yaml
apilink:
  services:
    myapi:
      spec-path: file:./my-api.json
      spec-sha256: "<64-char-sha256-hex>"
      base-url: https://api.example.com
      allowed-hosts: [api.example.com]
      auth:
        type: static-header
        header-name: Authorization   # or X-API-Key
        header-prefix: "Bearer "     # omit for raw API key headers
        value: ${MY_API_KEY}
      expose:
        operation-ids: [listItems]   # or "GET /items" if operationId is missing
```

### 3. Set tokens and start ApiLink

Bearer tokens must be distinct and at least 32 characters:

```bash
export APILINK_MCP_TOKEN="$(openssl rand -hex 24)"
export APILINK_ADMIN_TOKEN="$(openssl rand -hex 24)"
export MY_API_KEY="your-upstream-api-key"

./mvnw -pl apilink-server spring-boot:run \
  -Dspring-boot.run.arguments="--spring.config.additional-location=file:./local-services.yaml"
```

### 4. Verify it is running

```bash
# Readiness check (management port 8081)
curl -sf http://127.0.0.1:8081/actuator/health/readiness

# List compiled MCP tools
curl -sS -X POST http://127.0.0.1:8080/mcp \
  -H "Authorization: Bearer $APILINK_MCP_TOKEN" \
  -H "Content-Type: application/json" \
  -H "Accept: application/json, text/event-stream" \
  -d '{"jsonrpc":"2.0","id":"1","method":"tools/list","params":{}}'

# Inspect registered services (admin API)
curl -sS http://127.0.0.1:8080/admin/services \
  -H "Authorization: Bearer $APILINK_ADMIN_TOKEN"
```

---

## Try the Full OAuth 2.0 Demo (Docker + Built-In Mock API)

If you want to try user-delegated `oauth2-authorization-code` with PostgreSQL token vaulting and proactive background refresh, the `local` profile starts a built-in mock store + OAuth server on `127.0.0.1:18089`. Requires **Docker**:

```bash
# 1. Start PostgreSQL 16 (127.0.0.1:5432, db/user/pass = apilink)
docker compose up -d postgres

# 2. Start ApiLink under the local profile
./mvnw -pl apilink-server spring-boot:run -Dspring-boot.run.profiles=local
```

Then start an OAuth link flow, complete consent, and call a tool:

```bash
# Get a one-time OAuth launch URL (open it in your browser, or follow via curl below)
LAUNCH_URL=$(curl -sS -X POST http://127.0.0.1:8080/admin/oauth/shop/start \
  -H "Authorization: Bearer local-admin-token-0123456789abcdef0123456789abcd" \
  | sed -n 's/.*"launchUrl":"\([^"]*\)".*/\1/p')
curl -sS -L -c /tmp/apilink.cookies -b /tmp/apilink.cookies "$LAUNCH_URL"

# Call shop__listOrders through MCP (email/phone values are masked as [REDACTED])
curl -sS -X POST http://127.0.0.1:8080/mcp \
  -H "Authorization: Bearer local-mcp-token-0123456789abcdef0123456789abcdef" \
  -H "Content-Type: application/json" \
  -H "Accept: application/json, text/event-stream" \
  -d '{"jsonrpc":"2.0","id":"2","method":"tools/call","params":{"name":"shop__listOrders","arguments":{}}}'

# Stop Postgres when done
docker compose down
```

For connecting MCP clients (Claude Desktop, Cursor, etc.), key rotation, unlinking, and HTTP client setups, see **[`docs/local-quickstart.md`](./docs/local-quickstart.md)**.

---

## Minimal Configuration Patterns (`apilink.*`)

Configuration uses strict binding (`ignoreUnknownFields = false`). Keep defaults out of your override file—see [`src/main/resources/application.yaml`](./apilink-server/src/main/resources/application.yaml) for all default values (`defaults.*`, `pii-redaction.*`, `rate-limit.*`, `background-refresh.*`).

### M2M OAuth 2.0 (`oauth2-client-credentials`, Zero DB)

```yaml
apilink:
  services:
    billing:
      spec-path: file:./billing.json
      spec-sha256: "<64-char-sha256-hex>"
      base-url: https://api.billing.example.com
      allowed-hosts: [api.billing.example.com, auth.billing.example.com]
      auth:
        type: oauth2-client-credentials
        token-url: https://auth.billing.example.com/oauth/token
        client-id: ${BILLING_CLIENT_ID}
        client-secret: ${BILLING_CLIENT_SECRET}
        scopes: [invoices.read]
      expose:
        operation-ids: [listInvoices]
```

### User OAuth 2.0 (`oauth2-authorization-code`, PostgreSQL Vault)

Requires PostgreSQL (`spring.datasource.*`), `apilink.oauth.enabled: true`, a 32-byte Base64 AES-256 key (`openssl rand -base64 32`), and registering `<public-base-url>/oauth/<serviceId>/callback` as the redirect URI at your provider:

```yaml
apilink:
  oauth:
    enabled: true
    public-base-url: ${APILINK_PUBLIC_BASE_URL}
    encryption-keys:
      v1: ${APILINK_ENCRYPTION_KEY_V1}
  services:
    crm:
      spec-path: file:./crm.json
      spec-sha256: "<64-char-sha256-hex>"
      base-url: https://api.crm.example.com
      allowed-hosts: [api.crm.example.com, auth.crm.example.com]
      auth:
        type: oauth2-authorization-code
        authorize-url: https://auth.crm.example.com/oauth/authorize
        token-url: https://auth.crm.example.com/oauth/token
        client-id: ${CRM_CLIENT_ID}
        client-secret: ${CRM_CLIENT_SECRET}
        scopes: [contacts.read]
        # Optional v0.3 background keep-alive overrides (defaults: enabled=true, 12h interval)
        # background-refresh-enabled: true
        # keep-alive-interval-hours: 12
      expose:
        operation-ids: [listContacts, createNote]
        enabled-write-tools: [crm__createNote] # required opt-in for POST/PUT/PATCH
```

> **Security rules:** Never commit bearer tokens, client secrets, or AES keys. `mcp-bearer-tokens` and `admin-bearer-tokens` must be distinct (`>= 32` chars outside `local`). Remote HTTP/HTTPS `spec-path` URLs and external `$ref`s are rejected at boot.

---

## Architecture & Guardrails

![Hand-drawn architecture diagram of ApiLink showing the MCP request and safe response paths, upstream OpenAPI service, credential options, and the optional OAuth token vault.](./docs/images/apilink-architecture.svg)

An MCP request is authenticated and checked before the OpenAPI connector calls the upstream service. Responses return through projection, truncation, and PII redaction; upstream credentials can be static headers or OAuth, while the PostgreSQL token vault and background refresh are optional.

- **Zero-DB vs. Vaulted Mode:** With `apilink.oauth.enabled=false` (default), `OAuthAutoConfigurationImportFilter` disables JDBC, DataSource, Flyway, and the background refresh scheduler. With `enabled=true`, Flyway runs `V1`–`V3` and activates AES-256-GCM token storage plus multi-instance proactive token refresh.
- **SSRF & Payload Hardening:** Enforces `allowed-hosts` + DNS IP validation (`SsrfValidatingDnsResolver`), disables redirects/auto-retries/auto-decompression, caps upstream reads at 1 MiB, validates arguments against OpenAPI JSON Schemas, and runs structural truncation before Google RE2J PII redaction.
- **Observability:** Single-line ECS JSON logs on stdout, Prometheus metrics on port `8081` (`/actuator/prometheus`), and standardized 6-code MCP error payloads (`RATE_LIMITED`, `INVALID_ARGUMENTS`, `REAUTH_REQUIRED`, `RESPONSE_TOO_LARGE`, `REDACTION_FAILED`, `UPSTREAM_ERROR`).

---

## Build, Test & Dry-Run Validation

```bash
# Unit tests only (no Docker required)
./mvnw test

# Full unit + Testcontainers PostgreSQL integration suite (requires Docker)
./mvnw verify

# Build executable JAR and run bootless config/OpenAPI validation (no DB or free ports required)
./mvnw -DskipTests clean package
java -jar apilink-server/target/apilink-server-0.6.0.jar --spring.profiles.active=local --apilink.validate-only=true
```

## Secret Scanning

The [CI workflow](./.github/workflows/ci.yml) scans Git history with Gitleaks on branch pushes and pull requests before running verification. Pull requests use the base branch's trusted Gitleaks ignore list, so proposed ignore-list edits cannot suppress findings in the same PR. Version-tag releases are scanned by the [publish workflow](./.github/workflows/publish-package.yml), which only publishes after the scan and verification succeed. Findings fail the workflow, and secret values are redacted from its logs. The [Gitleaks ignore list](./.gitleaksignore) contains only exact fingerprints for verified local-demo/test fixtures and heuristic matches, not broad rule or path exclusions. If a finding is reported, revoke or rotate the credential immediately and assess whether the affected history must be removed; do not dismiss a finding without confirming it is not a real credential.

---

## Design Documents & Developer Guides

| Document | Date | Author | Components | Description |
| :--- | :--- | :--- | :--- | :--- |
| **[ApiLink v0.1](./docs/designs/apilink-v0.1.md)** | 2026-11-29 | ag | `mcp`, `oauth`, `connector.openapi`, `gateway`, `http`, `security`, `config`, `spi` | Core v0.1 stateless MCP proxy and conditional PostgreSQL OAuth 2.0 Token Vault. |
| **[ApiLink v0.2](./docs/designs/apilink-v0.2.md)** | 2026-12-17 | ag | `oauth`, `admin`, `connector.openapi`, `gateway`, `security`, `config`, `http` | Zero-DB `oauth2-client-credentials`, admin lifecycle APIs, OpenAPI `JsonMapper` + aliases + projections, opt-in CORS, and bootless validation. |
| **[ApiLink v0.3](./docs/designs/apilink-v0.3.md)** | 2026-12-18 | ag | `oauth`, `config`, `gateway` | In-app proactive OAuth 2.0 background token refresh with PostgreSQL row leasing, `invalid_client` resilience, and `SmartLifecycle` drain. |
| **[ApiLink v0.4](./docs/designs/apilink-v0.4.md)** | 2026-12-18 | ag | `apilink-core`, `apilink-server`, `spi`, `mcp`, `ci` | Namespace migration (`io.github.agrosu`), two-module split, DB-agnostic `TokenVault` SPI, flattened standalone POM, and GitHub Packages publishing. |

---

## Consuming `apilink-core` via GitHub Packages

Downstream Spring Boot 4.2 + Java 25 applications can import the lightweight, DB-free `apilink-core` library JAR (no PostgreSQL, JDBC, Flyway, Spring Security, or auto-configuration):

```xml
<repositories>
  <repository>
    <id>github</id>
    <url>https://maven.pkg.github.com/agrosu/ApiLink</url>
  </repository>
</repositories>

<dependencies>
  <dependency>
    <groupId>io.github.agrosu</groupId>
    <artifactId>apilink-core</artifactId>
    <version>0.6.0</version>
  </dependency>
</dependencies>
```

GitHub Packages requires authentication even for public packages (`GITHUB_TOKEN` in Actions, a `read:packages` PAT in `~/.m2/settings.xml` locally, or a Docker BuildKit secret `--mount=type=secret,id=maven_settings,target=/root/.m2/settings.xml` in container builds). Declare `org.springframework.ai:spring-ai-starter-mcp-server-webmvc` explicitly if you also extend `McpToolRegistrationConfig`.

For full consumer wiring (`ApiLinkCoreConfiguration`, `TokenVault`, optional `MeterRegistry`) and local development (`./mvnw -B -pl apilink-core install -DskipTests` → `0.6.0`), see [`apilink-core/README.md`](./apilink-core/README.md).

## Releasing

1. Confirm `main` is green in [`.github/workflows/ci.yml`](./.github/workflows/ci.yml) (`./mvnw -B -Dmaven.compiler.showDeprecation=true verify`).
2. Create and push a unique SemVer tag matching `v*.*.*`:
   ```bash
   git tag v0.6.0
   git push origin v0.6.0
   ```
3. Monitor [`.github/workflows/publish-package.yml`](./.github/workflows/publish-package.yml) — it sets the version from the tag, verifies both modules, and publishes only `io.github.agrosu:apilink-core` to GitHub Packages (`apilink-parent` and `apilink-server` skip deploy). GitHub Packages versions are immutable: a re-pushed tag fails with HTTP 409, so bump the version for any fix.
4. Pin downstream applications to the exact released version (e.g., `0.6.0`).

- **[`docs/local-quickstart.md`](./docs/local-quickstart.md)** — Detailed local setup, MCP/HTTP client integration, and OAuth walkthroughs.
- **[`apilink-core/README.md`](./apilink-core/README.md)** — Library interface, minimal consumer wiring, and local development workflow.
- **[`apilink-server/README.md`](./apilink-server/README.md)** — Standalone server modules, database migrations, and local/Docker run commands.
- **[`AGENTS.md`](./AGENTS.md)** — Agent onboarding, quick commands, and non-negotiables.
- **[`skills/api-link/SKILL.md`](./skills/api-link/SKILL.md)** — Engineering baseline, security guardrails, and pre-PR checklist.

---

## License

ApiLink Core is licensed under the **[Apache License, Version 2.0](./LICENSE)** (`Apache-2.0`).

Copyright © 2026 github.com/agrosu
