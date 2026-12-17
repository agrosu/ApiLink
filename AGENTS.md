# AGENTS.md — ApiLink

Guide for AI coding agents working in the **ApiLink** repository (`org.arrowcast:api-link`, package `org.arrowcast.apilink` — a self-hosted, vendor-agnostic MCP security gateway for OpenAPI 3.x services with conditional OAuth 2.0 token vaulting, built on Java 21 + Spring Boot 4.2.0 + Spring AI 2.1.0 + Maven).

## Start Here

- **Project Skill:** Read [`skills/api-link/SKILL.md`](skills/api-link/SKILL.md) for repo layout, build/test commands, **The Core Engineering & Hygiene Baseline**, security guardrails, and pre-PR checks.
- **Architecture Design:** See [`docs/designs/apilink-v0.1.md`](docs/designs/apilink-v0.1.md) (v0.1 security kernel) and [`docs/designs/apilink-v0.2.md`](docs/designs/apilink-v0.2.md) (v0.2 real-world OpenAPI engine, M2M OAuth, admin lifecycle APIs, opt-in `/mcp` CORS, and bootless validation).

## Quick Commands

```bash
./mvnw verify          # Run unit & Testcontainers integration tests
./mvnw spring-boot:run -Dspring-boot.run.profiles=local # Start locally (with docker compose postgres)
./mvnw clean package   # Build executable JAR (target/api-link-0.2.0-SNAPSHOT.jar)
java -jar target/api-link-0.2.0-SNAPSHOT.jar --spring.profiles.active=local --apilink.validate-only=true # Bootless dry-run validation
```

## Non-Negotiables

- Never commit API keys, bearer tokens, OAuth client secrets, or AES encryption keys; use environment variable placeholders in `application.yaml`.
- Security guardrails (auth chains, SSRF validation, schema validation, rate limits, truncate-before-redact PII redaction, `DELETE` boot ban, explicit write opt-in) must fail closed.
- Follow the Core Engineering & Hygiene Baseline in [`skills/api-link/SKILL.md`](skills/api-link/SKILL.md) on every change.
- Keep design docs under `docs/designs/` aligned with code whenever changing architecture or configuration schemas.
