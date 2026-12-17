# ApiLink Local Quickstart & Integration Guide

Step-by-step guide to running **ApiLink** locally, connecting an existing OpenAPI 3.x API, and connecting the local MCP server to AI/MCP clients or direct HTTP API clients.

---

## Architecture & Ports at a Glance

| Port / Endpoint | Purpose | Auth |
| :--- | :--- | :--- |
| `http://127.0.0.1:8080/mcp` | Stateless Streamable HTTP MCP server (`POST`) | `Authorization: Bearer <mcp-token>` |
| `http://127.0.0.1:8080/admin/oauth/{serviceId}/start` | Start headless OAuth 2.0 link flow (`POST`, requires `apilink.oauth.enabled=true`) | `Authorization: Bearer <admin-token>` |
| `http://127.0.0.1:8080/admin/oauth/rotate-keys` | Re-encrypt stored OAuth tokens under `active-key-id` (`POST`) | `Authorization: Bearer <admin-token>` |
| `http://127.0.0.1:8080/oauth/launch/{ticket}` | One-time browser redirect to IdP (`GET`) | One-time ticket |
| `http://127.0.0.1:8080/oauth/{serviceId}/callback` | OAuth 2.0 callback (`GET`) | Browser-binding cookie + state |
| `http://127.0.0.1:8081/actuator/health/readiness` | Readiness probe (includes `db` when OAuth is enabled) | Management port only (`:8080/actuator/**` returns `403`) |
| `http://127.0.0.1:8081/actuator/prometheus` | Prometheus metrics | Management port only |
| `http://127.0.0.1:18089` | Built-in `LocalMockUpstreamServer` (`local` profile only) | Mock OAuth 2.0 + Commerce API |

---

## Part 1: Start Everything Locally

### Prerequisites

- **JDK 21+** (`java -version`)
- **Docker** (required for PostgreSQL in the `local` profile and `./mvnw verify` Testcontainers tests)

### Option A: Full Local Stack (PostgreSQL + OAuth 2.0 + Built-in Mock Upstream)

The `local` profile (`src/main/resources/application-local.yaml`) preconfigures a `shop` service backed by `LocalMockUpstreamServer` on `127.0.0.1:18089` and local PostgreSQL 16 from `docker-compose.yml`.

1. **Start PostgreSQL 16:**
   ```bash
   docker compose up -d postgres
   ```
   Starts Postgres on `127.0.0.1:5432` with database/user/password `apilink`.

2. **(Optional) Run the full unit and integration test suite:**
   ```bash
   ./mvnw verify
   ```

3. **Start ApiLink with the `local` profile:**
   ```bash
   ./mvnw spring-boot:run -Dspring-boot.run.profiles=local
   ```
   Alternatively, build and run the executable JAR:
   ```bash
   ./mvnw -DskipTests clean package
   java -jar target/api-link-0.2.0-SNAPSHOT.jar --spring.profiles.active=local
   ```

4. **Verify readiness on management port `8081`:**
   ```bash
   curl -sf http://127.0.0.1:8081/actuator/health/readiness
   ```
   Expected response: `{"status":"UP"}`.

5. **Complete the OAuth 2.0 link flow for the mock `shop` service:**
   ```bash
   LAUNCH_URL=$(curl -sS -X POST http://127.0.0.1:8080/admin/oauth/shop/start \
     -H "Authorization: Bearer local-admin-token-0123456789abcdef0123456789abcd" \
     | sed -n 's/.*"launchUrl":"\([^"]*\)".*/\1/p')

   curl -sS -L -c /tmp/apilink.cookies -b /tmp/apilink.cookies "$LAUNCH_URL"
   ```
   Expected response: HTML page containing `Authorization Complete`.

6. **Verify live MCP tool invocation (with PII redaction):**
   ```bash
   curl -sS -X POST http://127.0.0.1:8080/mcp \
     -H "Authorization: Bearer local-mcp-token-0123456789abcdef0123456789abcdef" \
     -H "Content-Type: application/json" \
     -H "Accept: application/json, text/event-stream" \
     -d '{"jsonrpc":"2.0","id":"1","method":"tools/call","params":{"name":"shop__listOrders","arguments":{}}}'
   ```

7. **Clean up when finished:**
   ```bash
   docker compose down
   ```

### Option B: Lightweight Static-Header Mode (No Docker / No PostgreSQL)

When all configured upstream services use `type: static-header` and `apilink.oauth.enabled: false` (the default in `src/main/resources/application.yaml`), ApiLink suppresses JDBC/DataSource/Flyway auto-configuration and boots with **zero database dependencies**.

```bash
export APILINK_MCP_TOKEN="$(openssl rand -hex 24)"
export APILINK_ADMIN_TOKEN="$(openssl rand -hex 24)"
export INVENTORY_API_TOKEN="your-upstream-api-token"

./mvnw spring-boot:run \
  -Dspring-boot.run.arguments="--spring.config.additional-location=file:./local-services.yaml"
```

> **Token requirement:** `mcp-bearer-tokens` and `admin-bearer-tokens` must always be distinct. Outside the `local` profile, every bearer token must be at least **32 characters**.

---

## Part 2: Connect an Existing OpenAPI 3.x API

ApiLink compiles each upstream service from a **local, SHA-256-pinned OpenAPI 3.0 or 3.1 YAML/JSON file**.

### Step 1: Save the OpenAPI specification locally

Download or copy the API's OpenAPI `3.0.x` / `3.1.x` spec to a local path (for example `./specs/inventory-oas30.yaml`).

- `spec-path` must start with `file:` or `classpath:` (remote HTTP/HTTPS spec URLs are rejected at boot).
- External `$ref` pointers are rejected; all `$ref` targets must be local (`#/...`).
- Any `servers:` block inside the OpenAPI file is ignored—ApiLink routes strictly to `apilink.services.<serviceId>.base-url`.

### Step 2: Compute the SHA-256 digest

macOS:
```bash
shasum -a 256 ./specs/inventory-oas30.yaml
```
Linux:
```bash
sha256sum ./specs/inventory-oas30.yaml
```
Copy the 64-character lowercase hex digest for `spec-sha256`.

### Step 3: Declare the service in configuration

Create an external YAML file (e.g. `./local-services.yaml`) so you don't commit local overrides or secrets. Remember `apilink.*` uses strict binding (`ignoreUnknownFields = false`).

#### Example A: API Key or Static Bearer Token (`static-header`)

```yaml
apilink:
  services:
    inventory: # Must match ^[a-zA-Z0-9_-]{1,32}$ and must not contain '__'
      spec-path: file:./specs/inventory-oas30.yaml
      spec-sha256: "<64-char-sha256-hex>"
      base-url: https://api.inventory.example.com
      allowed-hosts:
        - api.inventory.example.com
      connect-timeout-ms: 3000 # optional per-service override
      read-timeout-ms: 15000   # optional per-service override
      auth:
        type: static-header
        header-name: Authorization # or X-API-Key
        header-prefix: "Bearer "   # omit or "" for raw API key headers
        value: ${INVENTORY_API_TOKEN}
      expose:
        operation-ids:
          - listStock              # matches OpenAPI operationId OR "GET /v1/stock"
          - reserveStock
        read-overrides: []         # optional: treat a POST search endpoint as READ
        enabled-write-tools:
          - inventory__reserveStock # required opt-in for POST/PUT/PATCH (<serviceId>__<operationId>)
```

#### Example B: OAuth 2.0 Authorization Code (`oauth2-authorization-code`)

1. Ensure PostgreSQL is running, `apilink.oauth.enabled: true`, `apilink.oauth.public-base-url` is set (e.g. `http://127.0.0.1:8080`), and a Base64-encoded 32-byte AES-256 key is provided in `apilink.oauth.encryption-keys.v1` (generate one with `openssl rand -base64 32`).
2. Register this exact redirect URI in your OAuth 2.0 provider:
   ```text
   http://127.0.0.1:8080/oauth/<serviceId>/callback
   ```
3. Configure the service (include both the API host and OAuth IdP host in `allowed-hosts`):
   ```yaml
   apilink:
     services:
       crm:
         spec-path: file:./specs/crm-oas30.yaml
         spec-sha256: "<64-char-sha256-hex>"
         base-url: https://api.crm.example.com
         allowed-hosts:
           - api.crm.example.com
           - auth.crm.example.com
         auth:
           type: oauth2-authorization-code
           authorize-url: https://auth.crm.example.com/oauth/authorize
           token-url: https://auth.crm.example.com/oauth/token
           client-id: ${CRM_CLIENT_ID}
           client-secret: ${CRM_CLIENT_SECRET}
           client-auth-method: client_secret_basic # client_secret_basic | client_secret_post | none
           scopes:
             - contacts.read
           scope-delimiter: " "
           pkce-enabled: true
           refresh-skew-seconds: 60
           extra-authorize-params: {}
           extra-token-params: {}
         expose:
           operation-ids:
             - listContacts
           read-overrides: []
           enabled-write-tools: []
   ```
4. Start ApiLink, generate a one-time launch URL, and **open `launchUrl` in your browser** to complete login and consent:
   ```bash
   curl -sS -X POST http://127.0.0.1:8080/admin/oauth/crm/start \
     -H "Authorization: Bearer $APILINK_ADMIN_TOKEN"
   ```

### Step 4: Launch ApiLink with your service configuration

```bash
./mvnw spring-boot:run \
  -Dspring-boot.run.profiles=local \
  -Dspring-boot.run.arguments="--spring.config.additional-location=file:./local-services.yaml"
```

### Startup & Governance Rules to Keep in Mind

- **Tool Naming:** Tools are compiled as `<serviceId>__<operationId>` (or `<serviceId>__<method>_<sanitized_path>` when `operationId` is absent). The final name must match `^[a-zA-Z0-9_-]{1,64}$`.
- **Method Policy:**
  - `GET` / `HEAD`: classified as `READ`.
  - `POST` / `PUT` / `PATCH`: classified as `WRITE` and omitted unless explicitly listed in `expose.enabled-write-tools` (or `POST` explicitly listed in `expose.read-overrides`).
  - `DELETE`: hard-banned at boot and cannot be enabled.
- **No Dangling Selectors:** Every entry in `operation-ids`, `read-overrides`, and `enabled-write-tools` must match an operation in the spec, or startup fails closed.
- **SSRF & Localhost Rules:**
  - Under the `local` profile (`local & !prod`), `http://` and loopback (`127.0.0.1`, `::1`) are allowed so ApiLink can proxy APIs running on your local machine.
  - Private LAN CIDRs (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) and cloud metadata ranges (`169.254.0.0/16`) are **always blocked**.
  - Outside the `local` profile, `https://` is mandatory and raw IP literals are rejected.
- **Supported Request Body Media Types:** `application/json` and `application/x-www-form-urlencoded`.

---

## Part 3: Connect the Local MCP Server to a Client

### Connection Parameters (Default `local` Profile)

| Parameter | Value |
| :--- | :--- |
| **Endpoint URL** | `http://127.0.0.1:8080/mcp` |
| **Transport** | Stateless Streamable HTTP (`POST /mcp`) |
| **Authorization Header** | `Authorization: Bearer local-mcp-token-0123456789abcdef0123456789abcdef` |
| **Required Request Headers** | `Content-Type: application/json` and `Accept: application/json, text/event-stream` |

> **Browser `Origin` Allowlist:** If a browser-based client sends an `Origin` header, `McpRequestGuardFilter` rejects it with `403 DISALLOWED_MCP_ORIGIN` unless that origin is explicitly added to `apilink.security.allowed-mcp-origins` (e.g. `["http://localhost:6274"]`).

### A. AI & IDE MCP Clients (Cursor, VS Code, JetBrains, Windsurf)

Add a Streamable HTTP server entry to your client's MCP configuration file (such as `.cursor/mcp.json` or `.mcp.json`):

```json
{
  "mcpServers": {
    "apilink-local": {
      "type": "streamable-http",
      "url": "http://127.0.0.1:8080/mcp",
      "headers": {
        "Authorization": "Bearer local-mcp-token-0123456789abcdef0123456789abcdef"
      }
    }
  }
}
```
*(Clients that don't recognize `"streamable-http"` typically accept `"type": "http"` or infer HTTP transport from `"url"`.)*

**Claude Code CLI:**
```bash
claude mcp add --transport http apilink-local http://127.0.0.1:8080/mcp \
  --header "Authorization: Bearer local-mcp-token-0123456789abcdef0123456789abcdef"
```

**Claude Desktop (`claude_desktop_config.json` via `mcp-remote` bridge):**
```json
{
  "mcpServers": {
    "apilink-local": {
      "command": "npx",
      "args": [
        "-y",
        "mcp-remote",
        "http://127.0.0.1:8080/mcp",
        "--header",
        "Authorization: Bearer local-mcp-token-0123456789abcdef0123456789abcdef"
      ]
    }
  }
}
```

### B. MCP Inspector (Interactive Local Debugger)

```bash
npx @modelcontextprotocol/inspector
```
1. Set **Transport Type** to `Streamable HTTP`.
2. Set **URL** to `http://127.0.0.1:8080/mcp`.
3. Add header `Authorization: Bearer local-mcp-token-0123456789abcdef0123456789abcdef`.
4. If connecting directly from the browser (bypassing Inspector's local proxy), add its origin (e.g. `http://localhost:6274`) to `apilink.security.allowed-mcp-origins`.

### C. Direct API Clients (`curl`, Postman, Bruno, Custom HTTP Clients)

Send stateless JSON-RPC 2.0 `POST` requests to `http://127.0.0.1:8080/mcp`. ApiLink compiles every OpenAPI operation into a collision-free nested argument object: `{ "path"?, "query"?, "headers"?, "body"? }`.

1. **Initialize MCP handshake:**
   ```bash
   curl -sS -X POST http://127.0.0.1:8080/mcp \
     -H "Authorization: Bearer local-mcp-token-0123456789abcdef0123456789abcdef" \
     -H "Content-Type: application/json" \
     -H "Accept: application/json, text/event-stream" \
     -d '{
       "jsonrpc": "2.0",
       "id": "init-1",
       "method": "initialize",
       "params": {
         "protocolVersion": "2025-03-26",
         "capabilities": {},
         "clientInfo": { "name": "local-api-client", "version": "1.0.0" }
       }
     }'
   ```

2. **List tools and their compiled JSON Schemas (`tools/list`):**
   ```bash
   curl -sS -X POST http://127.0.0.1:8080/mcp \
     -H "Authorization: Bearer local-mcp-token-0123456789abcdef0123456789abcdef" \
     -H "Content-Type: application/json" \
     -H "Accept: application/json, text/event-stream" \
     -d '{"jsonrpc":"2.0","id":"list-1","method":"tools/list","params":{}}'
   ```

3. **Invoke a READ tool with `path` and `headers` (`shop__getOrder`):**
   ```bash
   curl -sS -X POST http://127.0.0.1:8080/mcp \
     -H "Authorization: Bearer local-mcp-token-0123456789abcdef0123456789abcdef" \
     -H "Content-Type: application/json" \
     -H "Accept: application/json, text/event-stream" \
     -d '{
       "jsonrpc": "2.0",
       "id": "call-1",
       "method": "tools/call",
       "params": {
         "name": "shop__getOrder",
         "arguments": {
           "path": { "orderId": "ord-1001" },
           "headers": { "X-Trace-Hint": "smoke-test" }
         }
       }
     }'
   ```

4. **Invoke an opted-in WRITE tool with `path` and `body` (`shop__createOrderNote`):**
   ```bash
   curl -sS -X POST http://127.0.0.1:8080/mcp \
     -H "Authorization: Bearer local-mcp-token-0123456789abcdef0123456789abcdef" \
     -H "Content-Type: application/json" \
     -H "Accept: application/json, text/event-stream" \
     -d '{
       "jsonrpc": "2.0",
       "id": "call-2",
       "method": "tools/call",
       "params": {
         "name": "shop__createOrderNote",
         "arguments": {
           "path": { "orderId": "ord-1001" },
           "body": { "note": "Verified locally", "internal": true }
         }
       }
     }'
   ```

*(In Postman or Bruno, create a `POST` request to `http://127.0.0.1:8080/mcp`, set Bearer Auth to your MCP token, add `Accept: application/json, text/event-stream`, and send any JSON-RPC 2.0 payload above as raw JSON.)*
