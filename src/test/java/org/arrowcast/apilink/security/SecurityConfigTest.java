package org.arrowcast.apilink.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers.springSecurity;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.options;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.util.List;
import java.util.Map;

import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import jakarta.servlet.Filter;
import org.arrowcast.apilink.admin.AdminNotFoundAdvice;
import org.arrowcast.apilink.admin.AdminServiceController;
import org.arrowcast.apilink.config.ApiLinkProperties;
import org.arrowcast.apilink.connector.openapi.OpenApiConnector;
import org.arrowcast.apilink.gateway.AuditLogger;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpHeaders;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.access.intercept.AuthorizationFilter;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;
import tools.jackson.databind.ObjectMapper;

class SecurityConfigTest {

    @Test
    void mcpSecurityFilterChainOrdersRequestGuardBeforeAuditFilter() {
        WebApplicationContextRunner runner = new WebApplicationContextRunner()
                .withConfiguration(org.springframework.boot.autoconfigure.AutoConfigurations.of(
                        org.springframework.boot.security.autoconfigure.web.servlet.ServletWebSecurityAutoConfiguration.class
                ))
                .withUserConfiguration(
                        SecurityConfig.class,
                        TestDependencies.class
                );

        runner.run(context -> {
            assertThat(context).hasNotFailed();
            SecurityFilterChain mcpChain = context.getBean("mcpSecurityFilterChain", SecurityFilterChain.class);
            List<Filter> filters = mcpChain.getFilters();

            int corsIdx = indexOfType(filters, McpCorsFilter.class);
            int authzIdx = indexOfType(filters, AuthorizationFilter.class);
            int guardIdx = indexOfType(filters, McpRequestGuardFilter.class);
            int auditIdx = indexOfType(filters, McpAuditFilter.class);

            assertThat(corsIdx).isGreaterThanOrEqualTo(0);
            assertThat(authzIdx).isGreaterThan(corsIdx);
            assertThat(guardIdx).isGreaterThan(authzIdx);
            assertThat(auditIdx).isGreaterThan(guardIdx);

            // Verify case-insensitive Bearer prefix per RFC 6750 / RFC 9110
            Filter authFilter = filters.stream()
                    .filter(f -> f.getClass().getSimpleName().equals("BearerTokenAuthFilter"))
                    .findFirst()
                    .orElseThrow();
            for (String scheme : List.of("Bearer ", "bearer ", "BEARER ")) {
                org.springframework.security.core.context.SecurityContextHolder.clearContext();
                org.springframework.mock.web.MockHttpServletRequest req =
                        new org.springframework.mock.web.MockHttpServletRequest("POST", "/mcp");
                req.addHeader("Authorization", scheme + "mcp-token-0123456789abcdef0123456789abcdef");
                org.springframework.mock.web.MockHttpServletResponse res =
                        new org.springframework.mock.web.MockHttpServletResponse();
                authFilter.doFilter(req, res, (r, s) -> assertThat(
                        org.springframework.security.core.context.SecurityContextHolder.getContext().getAuthentication())
                        .isNotNull());
            }
            org.springframework.security.core.context.SecurityContextHolder.clearContext();
        });
    }

    @Test
    void mcpRequestGuardFilterRejectsDuplicateAndBlankOriginHeadersFailClosed() throws Exception {
        McpRequestGuardFilter filter = new McpRequestGuardFilter(
                65_536,
                List.of("https://allowed.example.com"),
                new ObjectMapper(),
                new AuditLogger(new SimpleMeterRegistry())
        );

        // 1. Single allowed Origin passes
        org.springframework.mock.web.MockHttpServletRequest allowedReq =
                new org.springframework.mock.web.MockHttpServletRequest("POST", "/mcp");
        allowedReq.addHeader("Origin", "https://allowed.example.com");
        allowedReq.setContent("{}".getBytes(java.nio.charset.StandardCharsets.UTF_8));
        org.springframework.mock.web.MockHttpServletResponse allowedRes =
                new org.springframework.mock.web.MockHttpServletResponse();
        filter.doFilter(allowedReq, allowedRes, (req, res) -> {});
        assertThat(allowedRes.getStatus()).isEqualTo(200);

        // 2. Single blank Origin fails closed with 403
        org.springframework.mock.web.MockHttpServletRequest blankReq =
                new org.springframework.mock.web.MockHttpServletRequest("POST", "/mcp");
        blankReq.addHeader("Origin", "   ");
        blankReq.setContent("{}".getBytes(java.nio.charset.StandardCharsets.UTF_8));
        org.springframework.mock.web.MockHttpServletResponse blankRes =
                new org.springframework.mock.web.MockHttpServletResponse();
        filter.doFilter(blankReq, blankRes, (req, res) -> {});
        assertThat(blankRes.getStatus()).isEqualTo(403);
        assertThat(blankRes.getContentAsString()).contains("DISALLOWED_MCP_ORIGIN");

        // 3. Duplicate Origin (allowed + evil) fails closed with 403
        org.springframework.mock.web.MockHttpServletRequest dupReq =
                new org.springframework.mock.web.MockHttpServletRequest("POST", "/mcp");
        dupReq.addHeader("Origin", "https://allowed.example.com");
        dupReq.addHeader("Origin", "https://evil.example.com");
        dupReq.setContent("{}".getBytes(java.nio.charset.StandardCharsets.UTF_8));
        org.springframework.mock.web.MockHttpServletResponse dupRes =
                new org.springframework.mock.web.MockHttpServletResponse();
        filter.doFilter(dupReq, dupRes, (req, res) -> {});
        assertThat(dupRes.getStatus()).isEqualTo(403);

        // 4. Duplicate Origin (blank + evil) fails closed with 403
        org.springframework.mock.web.MockHttpServletRequest blankDupReq =
                new org.springframework.mock.web.MockHttpServletRequest("POST", "/mcp");
        blankDupReq.addHeader("Origin", "");
        blankDupReq.addHeader("Origin", "https://evil.example.com");
        blankDupReq.setContent("{}".getBytes(java.nio.charset.StandardCharsets.UTF_8));
        org.springframework.mock.web.MockHttpServletResponse blankDupRes =
                new org.springframework.mock.web.MockHttpServletResponse();
        filter.doFilter(blankDupReq, blankDupRes, (req, res) -> {});
        assertThat(blankDupRes.getStatus()).isEqualTo(403);
    }

    @Test
    void adminSecurityChainProtectsAdminServicesAndReturns404ForOAuthStatusWhenOAuthDisabled() {
        WebApplicationContextRunner runner = new WebApplicationContextRunner()
                .withConfiguration(org.springframework.boot.autoconfigure.AutoConfigurations.of(
                        org.springframework.boot.webmvc.autoconfigure.WebMvcAutoConfiguration.class,
                        org.springframework.boot.webmvc.autoconfigure.DispatcherServletAutoConfiguration.class,
                        org.springframework.boot.http.converter.autoconfigure.HttpMessageConvertersAutoConfiguration.class,
                        org.springframework.boot.jackson.autoconfigure.JacksonAutoConfiguration.class,
                        org.springframework.boot.security.autoconfigure.web.servlet.ServletWebSecurityAutoConfiguration.class
                ))
                .withUserConfiguration(
                        SecurityConfig.class,
                        AdminServiceController.class,
                        AdminNotFoundAdvice.class,
                        TestDependencies.class
                );

        runner.run(context -> {
            assertThat(context).hasNotFailed();
            assertThat(context).hasBean("adminSecurityFilterChain");

            MockMvc mockMvc = MockMvcBuilders.webAppContextSetup((WebApplicationContext) context)
                    .apply(springSecurity())
                    .build();

            // Missing token -> 401
            mockMvc.perform(get("/admin/services"))
                    .andExpect(status().isUnauthorized())
                    .andExpect(header().string(HttpHeaders.WWW_AUTHENTICATE, "Bearer"))
                    .andExpect(header().string(HttpHeaders.CACHE_CONTROL, "no-store"));

            // Runtime MCP token -> 401
            mockMvc.perform(get("/admin/services")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer mcp-token-0123456789abcdef0123456789abcdef"))
                    .andExpect(status().isUnauthorized())
                    .andExpect(header().string(HttpHeaders.WWW_AUTHENTICATE, "Bearer"));

            // Admin token -> 200 with no-store & no-referrer
            mockMvc.perform(get("/admin/services")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer admin-token-0123456789abcdef0123456789abcd"))
                    .andExpect(status().isOk())
                    .andExpect(header().string(HttpHeaders.CACHE_CONTROL, "no-store"))
                    .andExpect(header().string("Referrer-Policy", "no-referrer"));

            // /admin/oauth/status with admin token -> 404 with no-store when apilink.oauth.enabled=false
            mockMvc.perform(get("/admin/oauth/status")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer admin-token-0123456789abcdef0123456789abcd"))
                    .andExpect(status().isNotFound())
                    .andExpect(header().string(HttpHeaders.CACHE_CONTROL, "no-store"))
                    .andExpect(header().string("Referrer-Policy", "no-referrer"));

            // When allowed-mcp-origins is empty, CORS is disabled: OPTIONS /mcp fails closed with 401 and zero CORS headers
            mockMvc.perform(options("/mcp")
                            .header(HttpHeaders.ORIGIN, "https://allowed.example.com")
                            .header(HttpHeaders.ACCESS_CONTROL_REQUEST_METHOD, "POST"))
                    .andExpect(status().isUnauthorized())
                    .andExpect(header().doesNotExist(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN))
                    .andExpect(header().doesNotExist(HttpHeaders.ACCESS_CONTROL_ALLOW_METHODS));
        });
    }

    @Test
    void mcpCorsFilterHandlesAllowlistedPreflightsRejectsInvalidOriginMethodHeaderAndIsolatesAdmin() throws Exception {
        SimpleMeterRegistry registry = new SimpleMeterRegistry();
        AuditLogger auditLogger = new AuditLogger(registry);

        // 1. Direct unit checks on McpCorsFilter (including preflight rate limiting & duplicate Origin)
        McpCorsFilter filter = new McpCorsFilter(
                List.of("https://Allowed.Example.com"),
                auditLogger,
                2,
                100L,
                io.github.bucket4j.TimeMeter.SYSTEM_MILLISECONDS
        );

        // Valid preflight (case-insensitive Origin match) -> 204 without auth
        org.springframework.mock.web.MockHttpServletRequest validPre =
                new org.springframework.mock.web.MockHttpServletRequest("OPTIONS", "/mcp");
        validPre.setRemoteAddr("10.1.0.1");
        validPre.addHeader(HttpHeaders.ORIGIN, "https://allowed.example.com");
        validPre.addHeader(HttpHeaders.ACCESS_CONTROL_REQUEST_METHOD, "POST");
        validPre.addHeader(HttpHeaders.ACCESS_CONTROL_REQUEST_HEADERS, "Authorization, Content-Type, Mcp-Protocol-Version");
        org.springframework.mock.web.MockHttpServletResponse validRes =
                new org.springframework.mock.web.MockHttpServletResponse();
        filter.doFilter(validPre, validRes, (req, res) -> {
            throw new AssertionError("Preflight must not invoke downstream chain");
        });
        assertThat(validRes.getStatus()).isEqualTo(204);
        assertThat(validRes.getHeader(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN)).isEqualTo("https://Allowed.Example.com");
        assertThat(validRes.getHeader(HttpHeaders.ACCESS_CONTROL_ALLOW_METHODS)).isEqualTo(McpCorsFilter.ALLOW_METHODS);
        assertThat(validRes.getHeader(HttpHeaders.ACCESS_CONTROL_ALLOW_HEADERS)).isEqualTo(McpCorsFilter.ALLOW_HEADERS);
        assertThat(validRes.getHeader(HttpHeaders.ACCESS_CONTROL_EXPOSE_HEADERS)).isEqualTo("X-Correlation-Id");
        assertThat(validRes.getHeader(HttpHeaders.ACCESS_CONTROL_MAX_AGE)).isEqualTo("600");
        assertThat(validRes.getHeader(HttpHeaders.VARY)).isEqualTo(McpCorsFilter.PREFLIGHT_VARY);
        assertThat(validRes.getHeader(HttpHeaders.ACCESS_CONTROL_ALLOW_CREDENTIALS)).isNull();

        // Duplicate Origin preflight -> 403 DISALLOWED_MCP_ORIGIN
        org.springframework.mock.web.MockHttpServletRequest dupPre =
                new org.springframework.mock.web.MockHttpServletRequest("OPTIONS", "/mcp");
        dupPre.setRemoteAddr("10.1.0.2");
        dupPre.addHeader(HttpHeaders.ORIGIN, "https://allowed.example.com");
        dupPre.addHeader(HttpHeaders.ORIGIN, "https://evil.example.com");
        dupPre.addHeader(HttpHeaders.ACCESS_CONTROL_REQUEST_METHOD, "POST");
        org.springframework.mock.web.MockHttpServletResponse dupRes =
                new org.springframework.mock.web.MockHttpServletResponse();
        filter.doFilter(dupPre, dupRes, (req, res) -> {});
        assertThat(dupRes.getStatus()).isEqualTo(403);
        assertThat(dupRes.getContentAsString()).contains("DISALLOWED_MCP_ORIGIN");
        assertThat(registry.get(AuditLogger.METRIC_AUTH_REJECTED)
                .tag("reason", "DISALLOWED_MCP_ORIGIN").tag("status", "403").counter().count()).isEqualTo(1.0);

        // Disallowed method -> 403 DISALLOWED_CORS_METHOD
        org.springframework.mock.web.MockHttpServletRequest badMethodPre =
                new org.springframework.mock.web.MockHttpServletRequest("OPTIONS", "/mcp");
        badMethodPre.setRemoteAddr("10.1.0.3");
        badMethodPre.addHeader(HttpHeaders.ORIGIN, "https://allowed.example.com");
        badMethodPre.addHeader(HttpHeaders.ACCESS_CONTROL_REQUEST_METHOD, "DELETE");
        org.springframework.mock.web.MockHttpServletResponse badMethodRes =
                new org.springframework.mock.web.MockHttpServletResponse();
        filter.doFilter(badMethodPre, badMethodRes, (req, res) -> {});
        assertThat(badMethodRes.getStatus()).isEqualTo(403);
        assertThat(badMethodRes.getContentAsString()).contains("DISALLOWED_CORS_METHOD");
        assertThat(registry.get(AuditLogger.METRIC_AUTH_REJECTED)
                .tag("reason", "DISALLOWED_CORS_METHOD").tag("status", "403").counter().count()).isEqualTo(1.0);

        // Disallowed header -> 403 DISALLOWED_CORS_HEADER
        org.springframework.mock.web.MockHttpServletRequest badHeaderPre =
                new org.springframework.mock.web.MockHttpServletRequest("OPTIONS", "/mcp");
        badHeaderPre.setRemoteAddr("10.1.0.4");
        badHeaderPre.addHeader(HttpHeaders.ORIGIN, "https://allowed.example.com");
        badHeaderPre.addHeader(HttpHeaders.ACCESS_CONTROL_REQUEST_METHOD, "POST");
        badHeaderPre.addHeader(HttpHeaders.ACCESS_CONTROL_REQUEST_HEADERS, "Authorization, X-Evil-Header");
        org.springframework.mock.web.MockHttpServletResponse badHeaderRes =
                new org.springframework.mock.web.MockHttpServletResponse();
        filter.doFilter(badHeaderPre, badHeaderRes, (req, res) -> {});
        assertThat(badHeaderRes.getStatus()).isEqualTo(403);
        assertThat(badHeaderRes.getContentAsString()).contains("DISALLOWED_CORS_HEADER");
        assertThat(registry.get(AuditLogger.METRIC_AUTH_REJECTED)
                .tag("reason", "DISALLOWED_CORS_HEADER").tag("status", "403").counter().count()).isEqualTo(1.0);

        // Per-IP preflight rate limit (capacity 2 for IP 10.1.0.1: 1 already consumed above, 2nd succeeds, 3rd -> 429)
        org.springframework.mock.web.MockHttpServletResponse secondOk =
                new org.springframework.mock.web.MockHttpServletResponse();
        filter.doFilter(validPre, secondOk, (req, res) -> {});
        assertThat(secondOk.getStatus()).isEqualTo(204);

        org.springframework.mock.web.MockHttpServletResponse rateLimited =
                new org.springframework.mock.web.MockHttpServletResponse();
        filter.doFilter(validPre, rateLimited, (req, res) -> {});
        assertThat(rateLimited.getStatus()).isEqualTo(429);
        assertThat(rateLimited.getHeader(HttpHeaders.RETRY_AFTER)).isNotBlank();

        // 2. Full SecurityFilterChain verification: CORS headers appear on 401 POST /mcp for allowlisted Origin,
        //    but NEVER on /admin/services!
        WebApplicationContextRunner runner = new WebApplicationContextRunner()
                .withConfiguration(org.springframework.boot.autoconfigure.AutoConfigurations.of(
                        org.springframework.boot.webmvc.autoconfigure.WebMvcAutoConfiguration.class,
                        org.springframework.boot.webmvc.autoconfigure.DispatcherServletAutoConfiguration.class,
                        org.springframework.boot.http.converter.autoconfigure.HttpMessageConvertersAutoConfiguration.class,
                        org.springframework.boot.jackson.autoconfigure.JacksonAutoConfiguration.class,
                        org.springframework.boot.security.autoconfigure.web.servlet.ServletWebSecurityAutoConfiguration.class
                ))
                .withUserConfiguration(
                        SecurityConfig.class,
                        AdminServiceController.class,
                        AdminNotFoundAdvice.class,
                        CorsEnabledTestDependencies.class
                );

        runner.run(context -> {
            assertThat(context).hasNotFailed();
            MockMvc mockMvc = MockMvcBuilders.webAppContextSetup((WebApplicationContext) context)
                    .apply(springSecurity())
                    .build();

            // Unauthenticated POST /mcp with allowlisted Origin returns 401 WITH Access-Control-Allow-Origin
            mockMvc.perform(post("/mcp")
                            .header(HttpHeaders.ORIGIN, "https://allowed.example.com")
                            .content("{}"))
                    .andExpect(status().isUnauthorized())
                    .andExpect(header().string(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN, "https://allowed.example.com"))
                    .andExpect(header().string(HttpHeaders.ACCESS_CONTROL_EXPOSE_HEADERS, "X-Correlation-Id"))
                    .andExpect(header().string(HttpHeaders.VARY, HttpHeaders.ORIGIN));

            // /admin/services must emit ZERO CORS headers even for an allowlisted MCP Origin
            mockMvc.perform(get("/admin/services")
                            .header(HttpHeaders.ORIGIN, "https://allowed.example.com")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer admin-token-0123456789abcdef0123456789abcd"))
                    .andExpect(status().isOk())
                    .andExpect(header().doesNotExist(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN));
        });
    }

    private static int indexOfType(List<Filter> filters, Class<? extends Filter> type) {
        for (int i = 0; i < filters.size(); i++) {
            if (type.isInstance(filters.get(i))) {
                return i;
            }
        }
        return -1;
    }

    @Configuration(proxyBeanMethods = false)
    static class TestDependencies {

        @Bean
        ApiLinkProperties apiLinkProperties() {
            return new ApiLinkProperties(
                    1,
                    new ApiLinkProperties.SecurityProperties(
                            List.of("mcp-token-0123456789abcdef0123456789abcdef"),
                            List.of("admin-token-0123456789abcdef0123456789abcd"),
                            65_536,
                            List.of()
                    ),
                    new ApiLinkProperties.OAuthProperties(false, "", 300, 30, "v1", Map.of()),
                    ApiLinkProperties.DefaultsProperties.standard(),
                    Map.of()
            );
        }

        @Bean
        OpenApiConnector openApiConnector() {
            return mock(OpenApiConnector.class);
        }

        @Bean
        ObjectMapper objectMapper() {
            return new ObjectMapper();
        }

        @Bean
        AuditLogger auditLogger() {
            return new AuditLogger(new SimpleMeterRegistry());
        }
    }

    @Configuration(proxyBeanMethods = false)
    static class CorsEnabledTestDependencies {

        @Bean
        ApiLinkProperties apiLinkProperties() {
            return new ApiLinkProperties(
                    1,
                    new ApiLinkProperties.SecurityProperties(
                            List.of("mcp-token-0123456789abcdef0123456789abcdef"),
                            List.of("admin-token-0123456789abcdef0123456789abcd"),
                            65_536,
                            List.of("https://allowed.example.com")
                    ),
                    new ApiLinkProperties.OAuthProperties(false, "", 300, 30, "v1", Map.of()),
                    ApiLinkProperties.DefaultsProperties.standard(),
                    Map.of()
            );
        }

        @Bean
        OpenApiConnector openApiConnector() {
            return mock(OpenApiConnector.class);
        }

        @Bean
        ObjectMapper objectMapper() {
            return new ObjectMapper();
        }

        @Bean
        AuditLogger auditLogger() {
            return new AuditLogger(new SimpleMeterRegistry());
        }
    }
}
