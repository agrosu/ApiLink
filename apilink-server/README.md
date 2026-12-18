# `apilink-server`

Standalone runnable Spring Boot 4.2 gateway application (`io.github.agrosu:apilink-server`) built on [`apilink-core`](../apilink-core/README.md). Adds conditional PostgreSQL OAuth 2.0 token vaulting, Flyway migrations, browser-bound PKCE setup endpoints, admin introspection, Spring Security filter chains, bootless dry-run validation, and a local mock upstream server.

- **Not published to GitHub Packages:** `<maven.deploy.skip>true</maven.deploy.skip>` is set in `apilink-server/pom.xml`.
- **Executable JAR:** Packaged by `spring-boot-maven-plugin` at `apilink-server/target/apilink-server-0.4.0-SNAPSHOT.jar` (copied into the root [`Dockerfile`](../Dockerfile)).
- **Explicit component scan:** `ApiLinkApplication` declares `@SpringBootApplication(scanBasePackages = "io.github.agrosu.apilink")` and `@ConfigurationPropertiesScan("io.github.agrosu.apilink.config")`.

## Package Interface

Base package: `io.github.agrosu.apilink.server`

| Package | Public Types | Role |
| :--- | :--- | :--- |
| `(root)` | `ApiLinkApplication` | Spring Boot entry point (`8080` API / `8081` management). Delegates directly to `ValidateOnlyRunner` and exits when `--apilink.validate-only=true` is requested. |
| `admin` | `AdminServiceController`, `AdminNotFoundAdvice` | Always-on, DB-free `GET /admin/services` returning secret-free catalog/policy summaries (`Cache-Control: no-store`, `Referrer-Policy: no-referrer`, sanitized `X-Correlation-Id`). `AdminNotFoundAdvice` handles 404s only for `/admin` and `/admin/**`. |
| `config` | `ServerEdgeConfigValidator`, `ValidateOnlyRunner`, `OAuthAutoConfigurationImportFilter`, `OAuthReadinessEnvironmentPostProcessor` | Fail-closed edge validation (`mcp-bearer-tokens`, `admin-bearer-tokens`, `mcp-max-request-bytes`, `allowed-mcp-origins`, and OAuth `public-base-url` / `state-ttl-seconds` / `public-endpoint-requests-per-minute`). Bootless `WebApplicationType.NONE` dry-run validator. `META-INF/spring.factories` hooks gating JDBC/Flyway auto-configs and adding `db` to readiness when `apilink.oauth.enabled=true`. |
| `oauth` | `JdbcTokenVault`, `OAuth2SetupController`, `OAuthEndpointRateLimitFilter`, `OAuthQueryScrubbingFilter` | Conditional (`apilink.oauth.enabled=true`) PostgreSQL `TokenVault` implementation, headless-initiated browser PKCE setup & lifecycle endpoints (`/admin/oauth/**`, `/oauth/launch/{ticket}`, `/oauth/{serviceId}/callback`), per-IP `/oauth/*` rate limiter (`10_000` max buckets, 5m idle eviction, 429 + `Retry-After`), and query-string log scrubber. |
| `security` | `SecurityConfig`, `McpCorsFilter`, `McpRequestGuardFilter`, `McpAuditFilter` | Three ordered stateless `SecurityFilterChain`s: `@Order(1)` `/mcp/**`, `@Order(2)` `/admin/**`, `@Order(3)` public OAuth callbacks + management Actuator + deny-all (`403 ROUTE_DENIED`). Non-`@Component` filters for opt-in exact-origin CORS (`120` req/min preflight cap), bounded body buffering / origin enforcement, and unknown-tool `TOOL_DENIED` auditing. |
| `local` | `LocalMockUpstreamServer` | `@Profile("local & !prod")` `SmartLifecycle` mock OAuth 2.0 IdP + commerce API bound to `127.0.0.1:18089` (only binds if a configured service targets that host/port). |

## Resources & Database Schema (`src/main/resources/`)

- `META-INF/spring.factories`: Registers `OAuthAutoConfigurationImportFilter` and `OAuthReadinessEnvironmentPostProcessor` (intentionally isolated to `apilink-server`, never shipped in `apilink-core`).
- `application.yaml`: Default production-safe config (`apilink.oauth.enabled: false`, empty env-var placeholders for secrets).
- `application-local.yaml`: Local dev profile (`local & !prod`) wired to local PostgreSQL (`docker-compose.yml`) and `LocalMockUpstreamServer`.
- `specs/local-mock-commerce-oas30.yaml`: Bundled mock OpenAPI 3.0 spec for local verification.
- `db/migration/`:
  - `V1__init_oauth_vault.sql`: Creates `oauth_tokens` (`PK (owner_id, service_id)`) and `oauth_pending_flows` plus `idx_oauth_pending_flows_expires_at`.
  - `V2__pending_flows_pk_and_cleanup.sql`: Switches `oauth_pending_flows` PK to `launch_ticket_hash`, makes `state_hash` and `browser_binding_hash` nullable until launch, and adds partial unique index `uq_oauth_pending_flows_state_hash`.
  - `V3__oauth_token_refresh_leasing.sql`: Adds `refresh_lease_owner`, `refresh_lease_until`, `consecutive_refresh_failures` (default `0`, `NOT NULL`), and `last_refreshed_at` (`NOT NULL`, backfilled from `updated_at`) to `oauth_tokens`.

## Key Invariants

- **Conditional zero-DB mode:** When `apilink.oauth.enabled=false`, `OAuthAutoConfigurationImportFilter` excludes Spring Boot 4.2 JDBC/Flyway auto-configurations so the server boots without PostgreSQL.
- **Auth chains fail closed:** All chains are stateless with CSRF/httpBasic/formLogin/logout disabled; bearer tokens are compared using SHA-256-normalized constant-time `MessageDigest.isEqual` without short-circuiting. `mcp-bearer-tokens` and `admin-bearer-tokens` must be non-empty, distinct, and `>= 32` characters outside `local`.
- **PostgreSQL vault concurrency:** `JdbcTokenVault` uses short explicit `TransactionTemplate` boundaries (never holding DB connections across HTTP), evaluates leases using PostgreSQL `now()`, commits refreshes with owner-only CAS (`version` AND `refresh_lease_owner`), re-encrypts checking `version` AND `key_id`, consumes launch tickets and pending states atomically (`DELETE ... RETURNING`), and cleans expired flows via `FOR UPDATE SKIP LOCKED LIMIT 100`.
- **OAuth query scrubbing:** `OAuthQueryScrubbingFilter` returns `null` from `getQueryString()` and clears MDC query keys on `/oauth/*` while preserving `getParameter(...)`.

## Side Effects

- Starts embedded Tomcat HTTP servers on ports `8080` (API) and `8081` (management/Actuator).
- Runs Flyway migrations and reads/writes `oauth_tokens` and `oauth_pending_flows` in PostgreSQL when `apilink.oauth.enabled=true`.
- Calls upstream OpenAPI services and OAuth 2.0 token endpoints via `apilink-core`.
- Emits ECS structured audit logs, Prometheus metrics (`/actuator/prometheus` on `8081`), and `Set-Cookie` headers during browser OAuth setup.
- Binds `127.0.0.1:18089` under `local & !prod` when configured services target it.

## Verification & Local Run

```bash
# Run unit tests only (no Docker required)
./mvnw -pl apilink-server test

# Run full unit + Testcontainers PostgreSQL integration tests (requires Docker)
./mvnw verify

# Build executable JAR and run bootless dry-run validation
./mvnw -pl apilink-server -am package -DskipTests
java -jar apilink-server/target/apilink-server-0.4.0-SNAPSHOT.jar --spring.profiles.active=local --apilink.validate-only=true

# Run locally with PostgreSQL + LocalMockUpstreamServer
docker compose up -d postgres
./mvnw -pl apilink-server spring-boot:run -Dspring-boot.run.profiles=local
```
