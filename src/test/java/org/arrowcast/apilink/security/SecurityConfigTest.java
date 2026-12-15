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
}
