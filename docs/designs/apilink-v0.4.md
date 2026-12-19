# ApiLink v0.4 — Multi-Module Packaging & GitHub Packages Publishing

* **Author:** agrosu
* **Status:** Implemented (`v0.4.0-SNAPSHOT` — Verified Locally & via Testcontainers; Remote Tag Release Pending)
* **Date:** 2026-12-18

## Overview

ApiLink (`v0.3.0-SNAPSHOT`, currently a single-module Maven application under `io.github.agrosu:api-link`) is being refactored into a multi-module Maven project (`v0.4.0`) under `io.github.agrosu` so that private enterprise Spring Boot 4.2 + Spring AI 2.1 applications can import its OpenAPI-to-MCP security gateway engine (`apilink-core`) as a lightweight, plain Maven library JAR from GitHub Packages (`https://maven.pkg.github.com/agrosu/ApiLink`), without inheriting PostgreSQL, Flyway, Spring Security filter chains, or Spring Boot auto-configuration.

The standalone runnable gateway remains in `apilink-server` and stays simple to build and run locally or in Docker (`./mvnw verify`, `./mvnw -pl apilink-server spring-boot:run -Dspring-boot.run.profiles=local`, `docker build`), preserving its PostgreSQL OAuth token vault, Flyway migrations, admin/OAuth HTTP controllers, and security filters. This release is strictly a namespace, packaging, and modularization refactor with no new end-user gateway features.

## Analysis

A 7-lens review against the live codebase identified six concrete coupling points, all now resolved into explicit design decisions:

1. **Core vs. Server Config Validation (`ApiLinkConfigValidator.java:70-130, 299-319`):**
   - `validate()` currently fails closed on `apilink.security.mcp-bearer-tokens`, `admin-bearer-tokens`, and `apilink.oauth.public-base-url` / `state-ttl-seconds` / `public-endpoint-requests-per-minute`.
   - Splitting validation into `validateCore()` (in `apilink-core`: schema version, defaults, PII, projections, services, OAuth key-ring/client config) and `validateServerEdge()` (in `apilink-server`: bearer tokens, MCP origins, public callback URL) keeps `apilink-server` fail-closed while letting enterprise consumers bring their own authentication and OAuth callback layer.

2. **Spring Stereotypes Without Auto-Configuration:**
   - `apilink-core` retains `@Component` / `@Configuration` / `@ConditionalOnProperty` on its core classes and ships **no** `AutoConfiguration.imports` and **no** `META-INF/spring.factories`.
   - `apilink-server`'s `ApiLinkApplication` (under `io.github.agrosu.apilink.server`) explicitly scans `io.github.agrosu.apilink` (`@SpringBootApplication(scanBasePackages = "io.github.agrosu.apilink")` + `@ConfigurationPropertiesScan("io.github.agrosu.apilink.config")`), keeping the standalone server zero-boilerplate to run.
   - Enterprise apps in their own root package do not trigger scanning of `io.github.agrosu.apilink` unless they opt in via `@Import` or `@ComponentScan`, and `META-INF/spring.factories` (`OAuthAutoConfigurationImportFilter` and `OAuthReadinessEnvironmentPostProcessor`) stays strictly in `apilink-server` so it never disables a consumer's own `DataSource`/Flyway auto-configuration.

3. **Zero Split Packages & Clean Public Seams:**
   - All server-only classes (`ApiLinkApplication`, `ValidateOnlyRunner`, `OAuthAutoConfigurationImportFilter`, `OAuthReadinessEnvironmentPostProcessor`, `JdbcTokenVault`, `OAuth2SetupController`, `OAuthEndpointRateLimitFilter`, `OAuthQueryScrubbingFilter`, `security/*`, `admin/*`, `local/*`) move under `io.github.agrosu.apilink.server.*`.
   - `OAuth2TokenCoordinator.tryExecuteWithKeyLock(...)` and `clearForceRefreshEpoch(...)` (currently package-private and called by `OAuth2SetupController`) are promoted to `public` with Javadoc specifying their concurrency contract.

4. **Extensible, Optional-Dependency `McpToolRegistrationConfig`:**
   - Request attribute constants (`ATTR_CORRELATION_ID`, `ATTR_MCP_REQUEST_ID`) move into `apilink-core` (`io.github.agrosu.apilink.mcp.McpRequestAttributes`), severing the dependency on `security.McpRequestGuardFilter`.
   - `McpToolRegistrationConfig` replaces its hardcoded `private static executeTool(...)` `"default"` owner with a `protected ExecutionContext resolveExecutionContext(McpTransportContext transportContext, McpSchema.CallToolRequest request)` hook (defaulting to `"default"` / `"MCP_CLIENT"` / `"runtime-token"`) so enterprise subclasses can plug in per-tenant `ownerId` / `actorId` without duplicating the class.
   - `spring-ai-starter-mcp-server-webmvc` is declared `<optional>true</optional>` in `apilink-core/pom.xml` (and a regular compile dependency in `apilink-server/pom.xml`) so consumers that only embed `ToolInvocationPipeline` / `OpenApiConnector` do not pull Tomcat or Spring AI MCP transitively.
   - **Classpath safety guardrail (secondary trade-off of 1B + 4B):** Because `McpToolRegistrationConfig` keeps `@Configuration` while `spring-ai-starter-mcp-server-webmvc` is `<optional>true</optional>`, `McpToolRegistrationConfig` must guard itself against missing MCP classes (e.g., `@ConditionalOnClass(name = "org.springframework.ai.mcp.server.webmvc.transport.WebMvcStatelessServerTransport")`) so a consumer using `@ComponentScan("io.github.agrosu.apilink")` without Spring AI MCP on the classpath does not fail with `NoClassDefFoundError`.

5. **Full 16-Method DB-Agnostic `TokenVault` SPI & Zero-Dependency `spi` Package:**
   - All 16 persistence methods currently on `JdbcTokenVault` (7 runtime refresh/lease methods + 4 browser OAuth pending-flow methods + 5 admin status/unlink/key-rotation methods) are extracted into `io.github.agrosu.apilink.spi.TokenVault`.
   - To keep `io.github.agrosu.apilink.spi` completely free of upward dependencies on `oauth`, the value records `OAuthTokenRecord`, `OAuthTokenStatusRecord`, `PendingFlowRecord`, and `TokenVault.DeleteResult` move into `io.github.agrosu.apilink.spi`.
   - `TokenVault` Javadoc must explicitly document the concurrency and clock invariants required of non-PostgreSQL implementations: lease expiration evaluated against the database server clock (avoiding multi-instance clock skew), and owner-only CAS on `saveRefreshedToken` (`version == expectedVersion && refresh_lease_owner == leaseOwner`) without rejecting a slow refresh whose lease timestamp elapsed if no peer claimed it.

6. **Standalone Flattened POM & Lightweight `apilink-core` Dependencies:**
   - `apilink-core` uses `flatten-maven-plugin` so the POM published to GitHub Packages has no `<parent>` reference and all dependency versions resolved—eliminating any need to publish `apilink-parent` and preventing parent POM property leakage into enterprise consumers. Note that the flattened POM pins resolved versions (including Spring Boot `4.2.0` and Spring AI `2.1.0`) and does not carry this repository's parent CVE overrides (`jackson-bom.version`, `tomcat.version`, `postgresql.version`, `commons-codec.version`, `objenesis.version`); consumers manage their own overrides via their BOM or `<dependencyManagement>`.
   - `apilink-core` excludes `spring-boot-starter-jdbc`, `spring-boot-starter-flyway`, `flyway-database-postgresql`, `postgresql`, `spring-boot-starter-security`, `spring-boot-starter-actuator`, and `micrometer-registry-prometheus` (using `io.micrometer:micrometer-core` instead for `AuditLogger`).
   - `apilink-server` sets `<maven.deploy.skip>true</maven.deploy.skip>`, keeps `spring-boot-maven-plugin` repackaging, and updates `Dockerfile` to copy `apilink-server/target/apilink-server-*.jar`.
   - `.github/workflows/publish-package.yml` uses `./mvnw`, passes `-DgenerateBackupPoms=false` to `versions:set`, runs full `./mvnw verify` across both modules before running `./mvnw -pl apilink-core deploy`, and triggers on `v*.*.*` tags.
   - `MockUpstreamServer` is used solely by `apilink-server` tests and moves to `apilink-server/src/test/java/io/github/agrosu/apilink/server/support/MockUpstreamServer.java` with no duplication and no `test-jar`.

## Goals vs. Non-Goals

* **In-Scope Goals:**
  - Migrate all Java packages, config references, docs, and Maven coordinates from `io.github.agrosu` to `io.github.agrosu`, targeting version `0.4.0`.
  - Split the repository into a two-module Maven build: `apilink-core` (published plain JAR + `-sources.jar` + flattened standalone POM) and `apilink-server` (runnable Spring Boot JAR + Docker image, not deployed to GitHub Packages).
  - Keep `apilink-core` lightweight and free of PostgreSQL, JDBC, Flyway, Spring Security filter chains, `/admin`/`/oauth` HTTP controllers, and Spring Boot auto-configuration, with `spring-ai-starter-mcp-server-webmvc` marked `<optional>true</optional>`.
  - Define the full 16-method DB-agnostic `TokenVault` SPI (and its 4 record types) in `io.github.agrosu.apilink.spi`, implemented by `io.github.agrosu.apilink.server.oauth.JdbcTokenVault`.
  - Move all server-only classes under `io.github.agrosu.apilink.server.*` with zero split packages.
  - Split config validation into `validateCore()` (`apilink-core`) and `validateServerEdge()` (`apilink-server`).
  - Make `McpToolRegistrationConfig` extensible via a `protected` `ExecutionContext` hook and decoupled from `security/`.
  - Add `.github/workflows/publish-package.yml` to verify and publish `io.github.agrosu:apilink-core` to GitHub Packages on `v*.*.*` SemVer tags.
  - Keep `apilink-server` simple to run locally and via Docker, with all existing unit and Testcontainers integration tests passing (`./mvnw verify`).

* **Out-of-Scope Non-Goals:**
  - No new end-user gateway capabilities (no 4-meta-tool engine, no MCP tool annotations, no execution receipts).
  - No speculative SPIs (`SpecCatalogProvider`, `ExecutionInterceptor`, `TenantContext`) beyond `TokenVault` and the `McpToolRegistrationConfig` context hook.
  - No Maven Central publishing (GitHub Packages is intentional for private enterprise consumption).
  - No non-Spring or pre-Spring Boot 4.2 runtime support.

## Alternatives Weighed

1. **Publishing to Maven Central vs. GitHub Packages:**
   - *Rejected by author:* GitHub Packages is chosen to optimize for private enterprise consumption via `GITHUB_TOKEN` / PAT.
2. **Spring Boot Auto-Configuration (`AutoConfiguration.imports`) in `apilink-core`:**
   - *Rejected by author:* Avoiding auto-configuration gives enterprise consumers explicit control over wiring, database backends, and security chains.
3. **Stripping `@Component` / `@Configuration` from `apilink-core` (pure Java core + manual `@Bean` wiring in `apilink-server`):**
   - *Rejected by author:* Keeping stereotypes on core classes (without `AutoConfiguration.imports`) preserves zero-boilerplate startup for `apilink-server` and lets Spring Boot consumers opt in via `@Import` / `@ComponentScan`.
4. **Lean 7-method `TokenVault` SPI (runtime refresh only):**
   - *Rejected by author:* Full 16-method `TokenVault` SPI maximizes reusable OAuth functionality in `apilink-core` across non-PostgreSQL databases.
5. **Single `ApiLinkConfigValidator` with a skip flag:**
   - *Rejected by author:* Splitting into `validateCore()` (core) and `validateServerEdge()` (server) keeps server-edge concerns cleanly separated from the library.
6. **Normal `compile` dependency for `spring-ai-starter-mcp-server-webmvc` in `apilink-core`:**
   - *Rejected by author:* Marking it `<optional>true</optional>` keeps `apilink-core` lightweight for consumers that do not need the WebMVC MCP starter.
7. **Deploying `apilink-parent` alongside `apilink-core`:**
   - *Rejected by author:* Using `flatten-maven-plugin` publishes a standalone `apilink-core` POM with no parent dependency.
8. **Keeping server classes in existing packages (split packages across JARs):**
   - *Rejected by author:* Moving server-only classes under `io.github.agrosu.apilink.server.*` eliminates split packages and forces clean public seams.
9. **Adding new capabilities (4-meta-tool engine, tool annotations, `SpecCatalogProvider`, `ExecutionInterceptor`, `TenantContext`) in v0.4:**
   - *Rejected by author:* v0.4 is strictly a packaging, namespace, and modularization refactor.

## Key Decisions & Staging for Next Steps

All architectural decisions are resolved and locked for `docs/designs/apilink-v0.4.md`:

| # | Decision Area | Locked Choice |
| :--- | :--- | :--- |
| 1 | Spring stereotypes in `apilink-core` | **Keep `@Component` / `@Configuration`**, ship **zero** `AutoConfiguration.imports` / `spring.factories`; `apilink-server` scans `io.github.agrosu.apilink` explicitly. |
| 2 | `TokenVault` SPI surface | **Full 16-method `TokenVault` SPI** in `io.github.agrosu.apilink.spi` (with `OAuthTokenRecord`, `OAuthTokenStatusRecord`, `PendingFlowRecord`, and `DeleteResult` moved into `spi`). |
| 3 | `ApiLinkConfigValidator` split | **`validateCore()`** in `apilink-core` + **`validateServerEdge()`** in `apilink-server`. |
| 4 | `McpToolRegistrationConfig` & MCP dep | Decouple `McpRequestAttributes`, add `protected` `ExecutionContext` hook, mark `spring-ai-starter-mcp-server-webmvc` **`<optional>true</optional>`**, and guard `McpToolRegistrationConfig` with `@ConditionalOnClass` for classpath safety. |
| 5 | Published Maven POM | **`flatten-maven-plugin`** producing a standalone `apilink-core` POM with no `<parent>` dependency; `apilink-server` skips deploy. |
| 6 | Server package layout | **`io.github.agrosu.apilink.server.*`** (zero split packages; promote `OAuth2TokenCoordinator`'s two lock/epoch methods to `public`). |
| 7 | Version & Namespace | **`io.github.agrosu`**, version **`0.4.0`** (`0.4.0-SNAPSHOT` on `main`, `0.4.0` on tag `v0.4.0`). |

## Post-Implementation Updates & Closed Questions

### Closed Questions
* **Optional MCP guard (`McpToolRegistrationConfig`):** Verified via `McpToolRegistrationConfigTest` with `FilteredClassLoader` hiding `org.springframework.ai.mcp`, `io.modelcontextprotocol`, and `jakarta.servlet` under both `@Import(McpToolRegistrationConfig.class)` and `@ComponentScan("io.github.agrosu.apilink.mcp")`. No `NoClassDefFoundError` occurs.
* **Flattened POM strategy:** Confirmed `flatten-maven-plugin` (`flattenMode=oss`, `updatePomFile=true`) produces `apilink-core/.flattened-pom.xml` with zero `<parent>` reference, explicit versions (`4.2.0` / `2.1.0`), `<optional>true</optional>` on `spring-ai-starter-mcp-server-webmvc`, and no inherited parent CVE overrides. Added explicit `<url>` and `<scm>` in `apilink-core/pom.xml` so Maven stops appending `/apilink-core`.
* **`MockUpstreamServer` placement:** Moved solely to `apilink-server/src/test/java/io/github/agrosu/apilink/server/support/MockUpstreamServer.java` (zero callers in `apilink-core` tests).
* **Stale metadata cleanup:** Updated `OpenApiConnector.DEFAULT_USER_AGENT` from `"ApiLink/0.2"` to `"ApiLink/0.4"` and removed nonexistent `api__search_endpoints` / `api__get_endpoint_schema` / `api__call_endpoint` rules from `apilink-server/src/main/resources/application.yaml` (updating `McpEndToEndIT` line 186 to assert rule `4.`).

### Additional Files & Hardening Added During Implementation
* **`apilink-core/src/main/java/io/github/agrosu/apilink/config/ApiLinkCoreConfiguration.java`** *(+ `ApiLinkCoreConfigurationTest`)*: `@Configuration(proxyBeanMethods = false) @EnableConfigurationProperties(ApiLinkProperties.class)` so consumers importing or scanning `apilink-core` get `ApiLinkProperties` binding without extra `@ConfigurationPropertiesScan` boilerplate.
* **`apilink-core/src/main/java/io/github/agrosu/apilink/gateway/AuditLogger.java`** *(+ `AuditLoggerWiringTest`)*: Added `@Autowired AuditLogger(ObjectProvider<MeterRegistry>)` falling back to `SimpleMeterRegistry` when no `MeterRegistry` bean exists (keeping `public AuditLogger(MeterRegistry)` unchanged).
* **`apilink-core/src/main/java/io/github/agrosu/apilink/config/ApiLinkProperties.java`**: Sorted `defaultHeaderNames` in `ServiceConfig.toString()` to eliminate a `Map.of` iteration-order test flake.
* **Public test-seam Javadoc:** Marked `OAuth2TokenCoordinator` Clock/instance-id constructors and `OAuth2BackgroundRefreshScheduler` Clock constructor + `runSweep()` as visible for testing (cross-module ITs in `apilink-server`), not part of the stable public API.
* **`.github/workflows/ci.yml`:** Added PR/push verification workflow (`push` to `main` and `pull_request`, JDK 21 `temurin`, `permissions: contents: read`, `./mvnw -B -Dmaven.compiler.showDeprecation=true verify`).
* **Added tests:** `McpToolRegistrationConfigTest`, `ApiLinkCoreConfigurationTest`, `AuditLoggerWiringTest` (`apilink-core`), and `ServerEdgeConfigValidatorTest`, `OAuthEndpointRateLimitFilterTest` (`apilink-server`).

### Verification Summary
* `./mvnw -B -Dmaven.compiler.showDeprecation=true verify`: `apilink-core` **215/215** unit tests, `apilink-server` **22/22** unit tests, **27/27** PostgreSQL Testcontainers integration tests, zero deprecation warnings.
* `./mvnw -pl apilink-core dependency:tree -Dscope=runtime`: zero `postgresql`, `spring-jdbc`, `flyway`, `spring-security`, `actuator`, or `micrometer-registry-prometheus`; `spring-ai-starter-mcp-server-webmvc` (and `spring-boot-starter-web` / `tomcat-embed-core`) are `(optional)`. (`tomcat-embed-el:11.0.29` is compile scope via `spring-boot-starter-validation` for Hibernate Validator EL expressions.)
* `jar tf` / split-package check: zero `BOOT-INF/`, zero `spring.factories` / `AutoConfiguration.imports` in `apilink-core`, zero overlapping Java packages between `apilink-core` and `apilink-server`.
* `java -jar apilink-server/target/apilink-server-0.4.0-SNAPSHOT.jar --spring.profiles.active=local --apilink.validate-only=true`: `VALID` (exit `0`).
* `docker build -t apilink:0.4.0-test .`: succeeded (67.2s).
* Isolated downstream consumer smoke test (`spring-boot-dependencies:4.2.0` + `apilink-core:0.4.0-SNAPSHOT`, no `apilink-parent`): passed with `JacksonAutoConfiguration`, `@Import(ApiLinkCoreConfiguration.class)`, and `@ComponentScan("io.github.agrosu.apilink")`.
* Local reactor `deploy` dry-run (`-DaltDeploymentRepository`): confirmed `apilink-parent` and `apilink-server` skipped deployment and only `apilink-core` uploaded its plain JAR, `-sources.jar`, and 3.6 kB flattened POM.
