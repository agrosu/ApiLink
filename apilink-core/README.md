# `apilink-core`

Published plain library JAR (`io.github.agrosu:apilink-core`, plus `-sources.jar` and a flattened standalone POM with no `<parent>` dependency) providing ApiLink's vendor-agnostic OpenAPI 3.x-to-MCP security gateway engine for Spring Boot 4.2 + Java 21 applications.

- **Packaging:** Plain JAR (no `spring-boot-maven-plugin` repackage, no `BOOT-INF/`).
- **Zero auto-configuration:** Ships no `META-INF/spring.factories` and no `AutoConfiguration.imports`. Consuming apps opt in explicitly via `@Import` or `@ComponentScan("io.github.agrosu.apilink")`.
- **No database, security, or actuator baggage:** Zero PostgreSQL, `spring-jdbc`, Flyway, Spring Security, Actuator, or Prometheus dependencies.
- **Optional MCP starter:** `org.springframework.ai:spring-ai-starter-mcp-server-webmvc` is declared `<optional>true</optional>`. `McpToolRegistrationConfig` is guarded with `@ConditionalOnClass` so non-MCP consumers can scan the package without pulling Tomcat or Spring AI MCP.
- **Flattened POM note:** The published POM pins resolved dependency versions (including Spring Boot `4.2.0` and Spring AI `2.1.0`) and does not carry this repository's parent CVE overrides (`jackson-bom.version`, `tomcat.version`, `postgresql.version`, `commons-codec.version`, `objenesis.version`). Downstream applications manage their own dependency versions and security overrides via their own BOM or `<dependencyManagement>`.

## Consuming via GitHub Packages

GitHub Packages requires authentication even for public repositories (`GITHUB_TOKEN` in Actions, a `read:packages` PAT in `~/.m2/settings.xml` locally, or a Docker BuildKit secret during image builds). Import `org.springframework.boot:spring-boot-dependencies:4.2.0` (or inherit `spring-boot-starter-parent:4.2.0`) in your consuming project so transitive dependency versions align cleanly.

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
    <version>0.5.0</version>
  </dependency>
  <!-- Optional: add explicitly only if you use or extend McpToolRegistrationConfig -->
  <dependency>
    <groupId>org.springframework.ai</groupId>
    <artifactId>spring-ai-starter-mcp-server-webmvc</artifactId>
    <version>2.1.0</version>
  </dependency>
</dependencies>
```

## Minimal Consumer Wiring

Because `apilink-core` ships zero auto-configuration, opt in explicitly from your Spring Boot 4.2 application:

```java
@SpringBootApplication
@Import(ApiLinkCoreConfiguration.class)       // enables @ConfigurationProperties binding for ApiLinkProperties
@ComponentScan("io.github.agrosu.apilink")    // registers core components (skips McpToolRegistrationConfig if MCP absent)
public class EnterpriseApplication {

    // Required only when apilink.oauth.enabled=true
    @Bean
    TokenVault tokenVault() {
        return new CustomDatabaseTokenVault();
    }
}
```

- **`ObjectMapper` (`tools.jackson.databind.ObjectMapper`):** Provided automatically by Spring Boot's `JacksonAutoConfiguration` in a `@SpringBootApplication`. If running a minimal non-Boot context, declare an `ObjectMapper` bean explicitly.
- **`MeterRegistry`:** Optional. `AuditLogger` uses the host application's `MeterRegistry` bean when present and falls back to an internal `SimpleMeterRegistry` via `ObjectProvider<MeterRegistry>` when Actuator is absent.
- **Configuration (`application.yaml`):** No server-edge bearer tokens, CORS origins, or `oauth.public-base-url` are required by `ApiLinkConfigValidator.validateCore()`:

```yaml
apilink:
  schema-version: 1
  oauth:
    enabled: false # set true only when providing a TokenVault bean + encryption keys
  services:
    inventory:
      spec-path: classpath:specs/inventory.yaml
      spec-sha256: "<64-char-hex-sha256>"
      base-url: https://api.inventory.example.com
      allowed-hosts:
        - api.inventory.example.com
      auth:
        type: static-header
        header-name: Authorization
        value: "Bearer ${INVENTORY_API_KEY}"
      expose:
        operation-ids:
          - listItems
```

## Local Development Workflow

For fast local iteration against a downstream project without tagging or pushing to GitHub Packages:

```bash
# Install apilink-core (plain JAR, -sources.jar, and flattened POM) into ~/.m2/repository
./mvnw -B -pl apilink-core install -DskipTests
```

Then point the downstream project to `io.github.agrosu:apilink-core:0.5.0`. For production builds, publish an immutable release (`vX.Y.Z`) and pin consumers to that exact version.

## Package Interface

Base package: `io.github.agrosu.apilink`

| Package | Public Types | Role |
| :--- | :--- | :--- |
| `spi` | `ActionType`, `ApiLinkException`, `CredentialProvider`, `ExecutionContext`, `OAuthTokenRecord`, `OAuthTokenStatusRecord`, `OwnerServiceKey`, `PendingFlowRecord`, `RateLimiter`, `TokenCipher`, `TokenVault`, `ToolCall`, `ToolDefinition`, `ToolExecutionOutput` | Pure-JDK extension contracts and immutable persistence/execution records. Zero upward dependencies. |
| `config` | `ApiLinkProperties`, `ApiLinkConfigValidator` | Typed `apilink.*` configuration binding and core startup validation (`validateCore()`, `collectCoreViolations()`, `validateAbsoluteUrl(...)`, `containsWhitespaceOrControl(...)`). Does not require server-edge bearer tokens, CORS origins, or `oauth.public-base-url`. |
| `http` | `AllowedHostsInterceptor`, `BoundedStreamReader`, `OutboundHeaderPolicy`, `ResponseTooLargeException`, `SharedHttpClientConfig`, `SsrfBlockedException`, `SsrfIpValidator`, `SsrfValidatingDnsResolver` | SSRF-hardened Apache HttpClient 5 builders, DNS IP validation, host allowlist enforcement, outbound header filtering, and bounded response streaming. |
| `connector.openapi` | `OpenApiCatalogLoader`, `OpenApiConnector`, `OpenApiOperationSpec`, `OpenApiParameterSpec`, `SelectiveSchemaCompactor` | Local SHA-256-pinned OpenAPI 3.0 / 3.1 compiler (native Jackson 3), schema compaction, and upstream HTTP operation executor. |
| `gateway` | `AuditLogger`, `Bucket4jRateLimiter`, `InvocationResult` (`Completed` / `Denied`), `JsonTruncator`, `PiiRedactor`, `ResponseProjector`, `ToolInvocationPipeline` | Policy enforcement pipeline: authorization, JSON Schema validation, rate limiting, projection, structural truncation, linear-time Google RE2J PII redaction, and ECS structured audit logging (`io.micrometer:micrometer-core`). |
| `oauth` | `AesGcmKeyRingTokenCipher`, `CompositeCredentialProvider`, `OAuth2BackgroundRefreshScheduler`, `OAuth2ClientCredentialsCoordinator`, `OAuth2TokenClient`, `OAuth2TokenCoordinator` | DB-free credential resolution, AES-256-GCM key-ring encryption, RFC 6749 §4.4 M2M caching, OAuth 2.0 token exchange/refresh client, single-flight refresh coordinator, and background keep-alive scheduler backed by `TokenVault`. |
| `mcp` | `McpRequestAttributes`, `McpToolRegistrationConfig` | Shared servlet request attribute keys (`ATTR_CORRELATION_ID`, `ATTR_MCP_REQUEST_ID`, `ATTR_MCP_METHOD`, `ATTR_MCP_TOOL_NAME`) and extensible Spring AI stateless MCP tool registration. |

## Extension Points for Downstream Apps

1. **Custom DB-agnostic `TokenVault` (`spi/TokenVault.java`):**
   Implement all 16 distinct methods (17 signatures including the paginated `findTokensNotUsingKey` overload) plus `TokenVault.DeleteResult` to back `OAuth2TokenCoordinator`, `OAuth2BackgroundRefreshScheduler`, and any OAuth setup flow with any database.
   Required invariants:
   - Evaluate lease expiration and backoff against the backing store's authoritative clock (not each JVM's wall clock) in `tryClaimRefreshLease` and `releaseRefreshLease`.
   - Enforce owner-only CAS on `saveRefreshedToken` (`ownerId`, `serviceId`, `version == expectedVersion`, `refreshLeaseOwner == leaseOwner`) without rejecting elapsed leases so slow refreshes do not lose provider-rotated refresh tokens.
   - Never hold database connections open across outbound HTTP calls.
   - Consume launch tickets and pending OAuth states atomically (`consumeLaunchTicket`, `consumePendingState`).

2. **Multi-tenant `McpToolRegistrationConfig` (`mcp/McpToolRegistrationConfig.java`):**
   Subclass `McpToolRegistrationConfig` and override:
   ```java
   protected ExecutionContext resolveExecutionContext(
           McpTransportContext transportContext,
           McpSchema.CallToolRequest request
   )
   ```
   to supply authenticated per-tenant `ownerId` and `actorId` values instead of the default `"default"` / `"MCP_CLIENT"` / `"runtime-token"`. `HANDSHAKE_CAPABILITIES` is `protected static final`.

3. **Coordinator lock & cooldown hooks (`oauth/OAuth2TokenCoordinator.java`):**
   Use public `tryExecuteWithKeyLock(OwnerServiceKey, Supplier<T>)` and `clearForceRefreshEpoch(OwnerServiceKey)` when linking, unlinking, or rotating keys for a service.

## Key Invariants & Limits

- **Core config (`ApiLinkConfigValidator`):** `SUPPORTED_SCHEMA_VERSION = 1`, `MIN_RESPONSE_RETURN_BYTES = 16_384`, `MAX_RESPONSE_RETURN_BYTES = 32_768`, `AES_256_KEY_BYTES = 32`, `MAX_TOOL_NAME_LENGTH = 64`; rejects simultaneous `local` and `prod` profiles.
- **OAuth cipher (`AesGcmKeyRingTokenCipher`):** `AES/GCM/NoPadding`, 12-byte IV, 128-bit tag, 32-byte key.
- **OAuth client & coordinators:** `MAX_TOKEN_RESPONSE_BYTES = 262_144`, `DEFAULT_EXPIRES_IN_SECONDS = 3_600`, `MAX_EXPIRES_IN_SECONDS = 315_360_000`; `OAuth2TokenCoordinator` uses `256` lock stripes (`LOCK_TIMEOUT_SECONDS = 10`), `10_000` max cooldown entries (`30s`), `PEER_LEASE_WAIT_MS = 5_000`, backoff `60s`–`3_600s`; `OAuth2ClientCredentialsCoordinator` uses `64` lock stripes, `1_000` max cache entries, `2h` access expiry; `OAuth2BackgroundRefreshScheduler` sweeps every `60s` (`MAX_ROWS_PER_SWEEP = 25`, `SHUTDOWN_AWAIT_SECONDS = 20`).
- **Shutdown ordering:** `OAuth2BackgroundRefreshScheduler.SHUTDOWN_PHASE` (`Integer.MAX_VALUE - 900`) drains before `OAuth2TokenCoordinator.SHUTDOWN_PHASE` (`Integer.MAX_VALUE - 1_000`).

## Side Effects

- Outbound HTTP requests via `OpenApiConnector` and `OAuth2TokenClient` (through SSRF-hardened Apache HttpClient 5).
- In-memory Caffeine caches (rate-limit buckets, M2M tokens, `401` force-refresh cooldown epochs) and striped `ReentrantLock`s.
- Background daemon thread (`apilink-oauth-bg-refresh`) when `apilink.oauth.enabled=true` and `OAuth2BackgroundRefreshScheduler` is active.
- Structured ECS logs via SLF4J and bounded-cardinality Micrometer metrics via `MeterRegistry`.
- `TokenVault` calls delegated strictly to the host-provided implementation.

## Verification

```bash
# Compile and run unit tests (no Docker required)
./mvnw -pl apilink-core test

# Package plain JAR, -sources.jar, and .flattened-pom.xml
./mvnw -pl apilink-core package -DskipTests
```
