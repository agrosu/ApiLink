---
name: api-link
license: Apache-2.0
description: >-
  Project guide, Core Engineering & Hygiene Baseline, and security guardrails
  for ApiLink (io.github.agrosu:apilink-parent) — a self-hosted, vendor-agnostic MCP
  security gateway for OpenAPI 3.x services with conditional OAuth 2.0 token
  vaulting. Use when planning, implementing, testing, reviewing, or documenting
  changes in this repository.
metadata:
  namespace: api-link
---

# ApiLink Project Skill

Use this skill whenever working on **ApiLink** (`io.github.agrosu:apilink-core` / `apilink-server`, package `io.github.agrosu.apilink`) — a self-hosted **Stateless MCP Security Gateway** for OpenAPI 3.x services with conditional PostgreSQL OAuth 2.0 token vaulting, built on **Java 21**, **Spring Boot 4.2.0**, **Spring AI 2.1.0**, and **Maven**.

## Repository Map

- [`README.md`](../../README.md) — Product overview, architecture diagram, `apilink.*` configuration schema, GitHub Packages consumption, and local Docker Compose + `curl` verification guide.
- [`pom.xml`](../../pom.xml) — Multi-module Maven parent (`io.github.agrosu:apilink-parent`, Java 21, Spring Boot 4.2.0, Spring AI 2.1.0, Jackson 3).
- [`apilink-core/`](../../apilink-core/) — Published plain library JAR (`io.github.agrosu:apilink-core`, packages `spi`, `config`, `http`, `oauth`, `connector.openapi`, `gateway`, `mcp`) with flattened standalone POM and optional Spring AI MCP dependency.
- [`apilink-server/`](../../apilink-server/) — Standalone runnable Spring Boot server (`io.github.agrosu:apilink-server`, package `io.github.agrosu.apilink.server.*`) containing `JdbcTokenVault`, Flyway migrations (`V1`–`V3`), `OAuth2SetupController`, `security`, `admin`, `local`, `application*.yaml`, and `META-INF/spring.factories`.
- [`docs/designs/`](../../docs/designs/) — Reviewed v0.1–v0.4 architecture and implementation plans.

## Build, Test & Run Commands

Always use the included Maven Wrapper (`./mvnw`) so builds stay reproducible across environments:

```bash
# Run all unit tests (*Test) and Testcontainers integration tests (*IT)
./mvnw verify

# Run unit tests only (no Docker required)
./mvnw test

# Run memory-capped OpenAPI compaction, projection & RE2J redaction checks
./mvnw test -Dtest='OpenApiCatalogLoaderTest,ResponseProjectorTest,PiiRedactorAndTruncatorTest' -DargLine='-Xmx512m'

# Package library + executable JAR and run bootless dry-run validation
./mvnw clean package
java -jar apilink-server/target/apilink-server-0.4.0-SNAPSHOT.jar --spring.profiles.active=local --apilink.validate-only=true

# Start locally with PostgreSQL (docker compose up -d postgres) + LocalMockUpstreamServer
./mvnw -pl apilink-server spring-boot:run -Dspring-boot.run.profiles=local
```

## 1. The Core Engineering & Hygiene Baseline

Apply these engineering standards on every change:

1. **Immutability & Constructor Injection:** Prefer Java `record`s, unmodifiable collections (`List.copyOf`, `Collections.unmodifiableMap`), defensive cloning of `byte[]` fields, and explicit constructor injection (no field injection).
2. **Explicit Timeouts & Error Boundaries:** Every outbound HTTP call, DB connection pool, lock acquisition, and stream read must have explicit bounded timeouts/caps and deterministic error mapping—never unbounded waits or uncaught raw transport exceptions.
3. **Deterministic Isolated Tests:** Unit tests must run fast with zero external network or Docker dependencies (using fixed `Clock`s and local JDK `HttpServer` harnesses); integration tests (`*IT.java`) must clean up state per test and avoid hardcoded port collisions across cached Spring contexts.
4. **Structured Logging Hygiene:** Emit single-line ECS structured events via SLF4J `addKeyValue(...)` with bounded-cardinality Micrometer tags (`tool`, `method`, `outcome`, `service`)—never log secrets, tokens, cookies, raw OAuth query strings, or unbounded user strings in metric labels.
5. **Lean Dependency & Boot 4.x Discipline:** Stay strictly on Spring Boot 4.2.0 / Spring AI 2.1.0 native Jackson 3 (`tools.jackson.*`) without introducing Jackson 2 databind/core or bloated transitive parsers; keep builds at zero compiler/deprecation warnings (`-Dmaven.compiler.showDeprecation=true`).
6. **Scoped Diffs & Repo Hygiene:** Keep changes tightly scoped to the task, remove dead boilerplate, never commit IDE/scratch files, and keep `docs/designs/`, `README.md`, and `AGENTS.md` aligned with code.

## 2. Security & Gateway Guardrails

Follow these non-negotiable security invariants on every change:

1. **Secrets Hygiene:** Never hardcode or commit API keys, bearer tokens, OAuth client secrets, or AES encryption keys in code, tests, or `application.yaml`. Reference secrets via environment variable placeholders (`${APILINK_*}`), redact secrets in `toString()`, and compare bearer tokens using SHA-256-normalized constant-time `MessageDigest.isEqual`.
2. **Fail-Closed Governance:** Authentication chains, `Origin` allowlists, `64 KiB` MCP request caps, `spec-sha256` pinning, `DELETE` boot bans, explicit `enabled-write-tools` opt-in, JSON Schema argument validation, Bucket4j quotas, OAuth `REAUTH_REQUIRED` states, and `PiiRedactor` depth limits (`64`) must all fail closed on misconfiguration or runtime error—never silently bypass guardrails.
3. **Untrusted Upstream Data:** Treat OpenAPI specs and upstream HTTP responses as untrusted input—forbid remote `spec-path` URLs and external `$ref`s, ignore spec `servers:`, enforce `AllowedHostsInterceptor` + stateless `SsrfValidatingDnsResolver` (blocking private/loopback/metadata/NAT64 ranges), disable HTTP redirects/auto-retries/auto-decompression, and cap upstream response streaming at `1 MiB` (`BoundedStreamReader`).
4. **Redaction Boundaries:** Never mutate outbound write payloads in ways that corrupt upstream calls; always run structural `JsonTruncator` *before* linear-time Google RE2J `PiiRedactor` on surviving `2xx` JSON, strip/redact upstream `4xx`/`5xx` bodies into bounded 256-char summaries, and scrub `/oauth/**` query strings at the servlet logging boundary.

## Pre-PR Checklist

- [ ] `./mvnw verify` passes with zero failures and zero compiler/deprecation warnings.
- [ ] `apilink.oauth.enabled=false` boots with zero JDBC/Flyway beans and `apilink.oauth.enabled=true` migrates PostgreSQL cleanly (`ApiLinkContextLoadIT`).
- [ ] No real secrets, tokens, or local IDE artifacts are staged.
- [ ] New `apilink.*` configuration keys are documented in [`README.md`](../../README.md) and [`docs/designs/apilink-v0.2.md`](../../docs/designs/apilink-v0.2.md) with env-var defaults.
- [ ] Architecture, endpoints, and configuration schemas match [`docs/designs/apilink-v0.2.md`](../../docs/designs/apilink-v0.2.md) and [`README.md`](../../README.md).
