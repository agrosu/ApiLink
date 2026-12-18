package org.arrowcast.apilink;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import java.util.Map;

import javax.sql.DataSource;

import io.modelcontextprotocol.server.McpStatelessServerFeatures;
import io.modelcontextprotocol.spec.McpSchema;
import org.arrowcast.apilink.oauth.OAuth2BackgroundRefreshScheduler;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.boot.testcontainers.service.connection.ServiceConnection;
import org.springframework.context.annotation.Bean;
import org.springframework.core.env.Environment;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.web.client.RestClient;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;

class ApiLinkContextLoadIT {

    private static final String TEST_MCP_TOKEN = "test-mcp-token-0123456789abcdef0123456789abcdef";
    private static final String TEST_ADMIN_TOKEN = "test-admin-token-0123456789abcdef0123456789abcd";
    private static final String TEST_AES_KEY_V1 = "YXBpbGluay1sb2NhbC1kZXYtYWVzLTI1Ni1rZXktMDE=";
    private static final String TEST_SPEC_SHA256 = "e1aaf788e85cc2f8d6ff5dc9e4441338c07ff3b7c5ab96a097e40bf397b723f8";
    private static final String TOOLS_LIST_REQUEST = """
            {"jsonrpc":"2.0","id":"phase0-1","method":"tools/list","params":{}}
            """;

    @TestConfiguration(proxyBeanMethods = false)
    static class Phase0TestConfig {

        @Bean
        List<McpStatelessServerFeatures.SyncToolSpecification> phase0SpikeTools() {
            McpSchema.Tool pingTool = McpSchema.Tool.builder(
                            "phase0__ping",
                            Map.of("type", "object", "properties", Map.of()))
                    .description("Phase 0 stateless MCP verification tool")
                    .build();

            McpStatelessServerFeatures.SyncToolSpecification spec =
                    new McpStatelessServerFeatures.SyncToolSpecification(
                            pingTool,
                            (transportContext, request) -> McpSchema.CallToolResult.builder()
                                    .addTextContent("{\"ok\":true}")
                                    .isError(false)
                                    .build()
                    );
            return List.of(spec);
        }

        @Bean
        @ConditionalOnMissingBean(SecurityFilterChain.class)
        SecurityFilterChain phase0PermissiveTestSecurityFilterChain(HttpSecurity http) throws Exception {
            return http
                    .csrf(csrf -> csrf.disable())
                    .sessionManagement(sm -> sm.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                    .authorizeHttpRequests(auth -> auth
                            .requestMatchers("/mcp", "/mcp/**").permitAll()
                            .anyRequest().denyAll())
                    .build();
        }
    }

    @Nested
    @SpringBootTest(
            classes = {ApiLinkApplication.class, Phase0TestConfig.class},
            webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
            properties = {
                    "management.server.port=0",
                    "apilink.oauth.enabled=false",
                    "apilink.security.mcp-bearer-tokens[0]=" + TEST_MCP_TOKEN,
                    "apilink.security.admin-bearer-tokens[0]=" + TEST_ADMIN_TOKEN,
                    "apilink.services.shop.spec-path=classpath:specs/local-mock-commerce-oas30.yaml",
                    "apilink.services.shop.spec-sha256=" + TEST_SPEC_SHA256,
                    "apilink.services.shop.base-url=https://api.shop.example.test",
                    "apilink.services.shop.allowed-hosts[0]=api.shop.example.test",
                    "apilink.services.shop.auth.type=static-header",
                    "apilink.services.shop.auth.header-name=Authorization",
                    "apilink.services.shop.auth.header-prefix=Bearer ",
                    "apilink.services.shop.auth.value=test-static-upstream-token",
                    "apilink.services.shop.expose.operation-ids[0]=listOrders",
                    "apilink.services.billing.spec-path=classpath:specs/local-mock-commerce-oas30.yaml",
                    "apilink.services.billing.spec-sha256=" + TEST_SPEC_SHA256,
                    "apilink.services.billing.base-url=https://api.billing.example.test",
                    "apilink.services.billing.allowed-hosts[0]=api.billing.example.test",
                    "apilink.services.billing.allowed-hosts[1]=auth.billing.example.test",
                    "apilink.services.billing.auth.type=oauth2-client-credentials",
                    "apilink.services.billing.auth.token-url=https://auth.billing.example.test/oauth/token",
                    "apilink.services.billing.auth.client-id=billing-client",
                    "apilink.services.billing.auth.client-secret=billing-secret",
                    "apilink.services.billing.auth.client-auth-method=client_secret_basic",
                    "apilink.services.billing.auth.scopes[0]=invoices.read",
                    "apilink.services.billing.expose.operation-ids[0]=listOrders"
            }
    )
    class StaticOnlyStartup {

        @LocalServerPort
        int port;

        @Autowired
        ObjectProvider<DataSource> dataSourceProvider;

        @Autowired
        ObjectProvider<Flyway> flywayProvider;

        @Autowired
        ObjectProvider<JdbcClient> jdbcClientProvider;

        @Autowired
        ObjectProvider<OAuth2BackgroundRefreshScheduler> backgroundRefreshSchedulerProvider;

        @Autowired
        Environment environment;

        @Test
        void bootsWithoutDatabaseBeansAndServesStatelessMcpToolsList() {
            assertThat(dataSourceProvider.getIfAvailable()).isNull();
            assertThat(flywayProvider.getIfAvailable()).isNull();
            assertThat(jdbcClientProvider.getIfAvailable()).isNull();
            assertThat(backgroundRefreshSchedulerProvider.getIfAvailable()).isNull();
            assertThat(environment.getProperty("management.endpoint.health.group.readiness.include"))
                    .isEqualTo("readinessState");

            ResponseEntity<String> response = postMcpToolsList(port);
            assertThat(response.getStatusCode().value()).isEqualTo(200);
            assertThat(response.getBody())
                    .contains("phase0__ping")
                    .contains("billing__listOrders");

            RestClient client = RestClient.builder()
                    .baseUrl("http://127.0.0.1:" + port)
                    .build();

            // Always-on GET /admin/services works with zero DB beans and requires admin token
            ResponseEntity<String> adminServices = client.get()
                    .uri("/admin/services")
                    .header(HttpHeaders.AUTHORIZATION, "Bearer " + TEST_ADMIN_TOKEN)
                    .retrieve()
                    .toEntity(String.class);
            assertThat(adminServices.getStatusCode().value()).isEqualTo(200);
            assertThat(adminServices.getHeaders().getFirst(HttpHeaders.CACHE_CONTROL)).isEqualTo("no-store");
            assertThat(adminServices.getBody())
                    .contains("\"oauthEnabled\":false")
                    .contains("\"serviceId\":\"billing\"")
                    .contains("\"serviceId\":\"shop\"")
                    .doesNotContain("billing-secret")
                    .doesNotContain("test-static-upstream-token");

            // Conditional GET /admin/oauth/status returns 404 with no-store when apilink.oauth.enabled=false
            ResponseEntity<String> oauthStatusRes = client.get()
                    .uri("/admin/oauth/status")
                    .header(HttpHeaders.AUTHORIZATION, "Bearer " + TEST_ADMIN_TOKEN)
                    .exchange((req, res) -> ResponseEntity.status(res.getStatusCode())
                            .headers(res.getHeaders())
                            .body(res.bodyTo(String.class)));
            assertThat(oauthStatusRes.getStatusCode().value()).isEqualTo(404);
            assertThat(oauthStatusRes.getHeaders().getFirst(HttpHeaders.CACHE_CONTROL)).isEqualTo("no-store");
            assertThat(oauthStatusRes.getHeaders().getFirst("Referrer-Policy")).isEqualTo("no-referrer");
        }
    }

    @Nested
    @Testcontainers
    @SpringBootTest(
            classes = {ApiLinkApplication.class, Phase0TestConfig.class},
            webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
            properties = {
                    "management.server.port=0",
                    "apilink.oauth.enabled=true",
                    "apilink.oauth.public-base-url=https://apilink.example.test",
                    "apilink.oauth.active-key-id=v1",
                    "apilink.oauth.encryption-keys.v1=" + TEST_AES_KEY_V1,
                    "apilink.security.mcp-bearer-tokens[0]=" + TEST_MCP_TOKEN,
                    "apilink.security.admin-bearer-tokens[0]=" + TEST_ADMIN_TOKEN,
                    "apilink.services.shop.spec-path=classpath:specs/local-mock-commerce-oas30.yaml",
                    "apilink.services.shop.spec-sha256=" + TEST_SPEC_SHA256,
                    "apilink.services.shop.base-url=https://api.shop.example.test",
                    "apilink.services.shop.allowed-hosts[0]=api.shop.example.test",
                    "apilink.services.shop.allowed-hosts[1]=auth.shop.example.test",
                    "apilink.services.shop.auth.type=oauth2-authorization-code",
                    "apilink.services.shop.auth.authorize-url=https://auth.shop.example.test/oauth/authorize",
                    "apilink.services.shop.auth.token-url=https://auth.shop.example.test/oauth/token",
                    "apilink.services.shop.auth.client-id=test-shop-client",
                    "apilink.services.shop.auth.client-secret=test-shop-secret",
                    "apilink.services.shop.auth.client-auth-method=client_secret_basic",
                    "apilink.services.shop.auth.scopes[0]=orders.read",
                    "apilink.services.shop.expose.operation-ids[0]=listOrders"
            }
    )
    class OAuthEnabledStartup {

        @Container
        @ServiceConnection
        static final PostgreSQLContainer postgres = new PostgreSQLContainer("postgres:16-alpine");

        @LocalServerPort
        int port;

        @Autowired
        ObjectProvider<DataSource> dataSourceProvider;

        @Autowired
        ObjectProvider<Flyway> flywayProvider;

        @Autowired
        ObjectProvider<OAuth2BackgroundRefreshScheduler> backgroundRefreshSchedulerProvider;

        @Autowired
        JdbcClient jdbcClient;

        @Autowired
        Environment environment;

        @Test
        void migratesOAuthVaultTablesUpdatesReadinessGroupAndServesStatelessMcpToolsList() {
            assertThat(dataSourceProvider.getIfAvailable()).isNotNull();
            assertThat(flywayProvider.getIfAvailable()).isNotNull();
            assertThat(backgroundRefreshSchedulerProvider.getIfAvailable()).isNotNull();
            assertThat(environment.getProperty("management.endpoint.health.group.readiness.include"))
                    .isEqualTo("readinessState,db");

            Long oauthTokensCount = jdbcClient.sql("SELECT COUNT(*) FROM oauth_tokens")
                    .query(Long.class)
                    .single();
            Long pendingFlowsCount = jdbcClient.sql("SELECT COUNT(*) FROM oauth_pending_flows")
                    .query(Long.class)
                    .single();
            assertThat(oauthTokensCount).isZero();
            assertThat(pendingFlowsCount).isZero();

            ResponseEntity<String> response = postMcpToolsList(port);
            assertThat(response.getStatusCode().value()).isEqualTo(200);
            assertThat(response.getBody()).contains("phase0__ping");
        }
    }

    private static ResponseEntity<String> postMcpToolsList(int port) {
        RestClient client = RestClient.builder()
                .baseUrl("http://127.0.0.1:" + port)
                .build();

        return client.post()
                .uri("/mcp")
                .header(HttpHeaders.AUTHORIZATION, "Bearer " + TEST_MCP_TOKEN)
                .header(HttpHeaders.ACCEPT, MediaType.APPLICATION_JSON_VALUE + ", " + MediaType.TEXT_EVENT_STREAM_VALUE)
                .contentType(MediaType.APPLICATION_JSON)
                .body(TOOLS_LIST_REQUEST)
                .retrieve()
                .toEntity(String.class);
    }
}
