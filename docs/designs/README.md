# Design Documents

Index of formal design documents and RFCs for **ApiLink** (`org.arrowcast:api-link`).

| Design Document | Date | Author | Components | Description |
| :--- | :--- | :--- | :--- | :--- |
| [ApiLink v0.1 — Vendor-Agnostic Stateful OAuth 2.0 & OpenAPI 3.x MCP Security Gateway](./apilink-v0.1.md) | 2026-11-29 | ag | `mcp`, `oauth`, `connector.openapi`, `gateway`, `http`, `security`, `config`, `spi` | Architecture and implementation plan for the v0.1 self-hosted MCP proxy and conditional PostgreSQL OAuth 2.0 Token Vault on Java 21 and Spring Boot 4.2.0. |
| [ApiLink v0.2 — First Real-World OpenAPI-to-MCP Connector & Operator UX](./apilink-v0.2.md) | 2026-12-17 | ag | `oauth`, `admin`, `connector.openapi`, `gateway`, `security`, `config`, `http` | Next chapter after v0.1: consolidates the merged v0.2 hardening baseline and specifies zero-DB `oauth2-client-credentials`, operator admin lifecycle/introspection APIs, OpenAPI `JsonMapper` + `explode: false` query arrays + `operationId` aliases + `+json` bodies, per-service `default-headers` & overrides, nested pagination preservation + `response-projections`, bounded `X-Rate-Limit-Reset` 429 fallback, opt-in fail-closed `/mcp` CORS, and bootless `--apilink.validate-only=true` validation. |
