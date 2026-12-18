# AGENTS.md — ApiLink

Guide for AI coding agents working in the **ApiLink** repository (`io.github.agrosu:apilink-parent`, modules `apilink-core` and `apilink-server`, package `io.github.agrosu.apilink` — a self-hosted, vendor-agnostic MCP security gateway for OpenAPI 3.x services with conditional OAuth 2.0 token vaulting, built on Java 21 + Spring Boot 4.2.0 + Spring AI 2.1.0 + Maven).

## Start Here

- **Project Skill:** Read [`skills/api-link/SKILL.md`](skills/api-link/SKILL.md) for repo layout, build/test commands, **The Core Engineering & Hygiene Baseline**, security guardrails, and pre-PR checks.
- **Architecture Design:** See [`docs/designs/apilink-v0.1.md`](docs/designs/apilink-v0.1.md) (v0.1 security kernel), [`docs/designs/apilink-v0.2.md`](docs/designs/apilink-v0.2.md) (v0.2 real-world OpenAPI engine), [`docs/designs/apilink-v0.3.md`](docs/designs/apilink-v0.3.md) (v0.3 background OAuth refresh), and [`docs/designs/apilink-v0.4.md`](docs/designs/apilink-v0.4.md) (v0.4 multi-module `apilink-core` / `apilink-server` packaging and GitHub Packages publishing).

## Quick Commands

```bash
./mvnw verify          # Run unit & Testcontainers integration tests across both modules
./mvnw -pl apilink-server spring-boot:run -Dspring-boot.run.profiles=local # Start locally (with docker compose postgres)
./mvnw clean package   # Build apilink-core library JAR + apilink-server executable JAR (apilink-server/target/apilink-server-0.4.0-SNAPSHOT.jar)
java -jar apilink-server/target/apilink-server-0.4.0-SNAPSHOT.jar --spring.profiles.active=local --apilink.validate-only=true # Bootless dry-run validation
```

## Non-Negotiables

- Never commit API keys, bearer tokens, OAuth client secrets, or AES encryption keys; use environment variable placeholders in `application.yaml`.
- Security guardrails (auth chains, SSRF validation, schema validation, rate limits, truncate-before-redact PII redaction, `DELETE` boot ban, explicit write opt-in) must fail closed.
- Follow the Core Engineering & Hygiene Baseline in [`skills/api-link/SKILL.md`](skills/api-link/SKILL.md) on every change.
- Keep design docs under `docs/designs/` aligned with code whenever changing architecture or configuration schemas.
