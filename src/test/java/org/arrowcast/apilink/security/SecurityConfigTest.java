package org.arrowcast.apilink.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

import java.util.List;
import java.util.Map;

import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import jakarta.servlet.Filter;
import org.arrowcast.apilink.config.ApiLinkProperties;
import org.arrowcast.apilink.connector.openapi.OpenApiConnector;
import org.arrowcast.apilink.gateway.AuditLogger;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.access.intercept.AuthorizationFilter;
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

            int authzIdx = indexOfType(filters, AuthorizationFilter.class);
            int guardIdx = indexOfType(filters, McpRequestGuardFilter.class);
            int auditIdx = indexOfType(filters, McpAuditFilter.class);

            assertThat(authzIdx).isGreaterThanOrEqualTo(0);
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
}
