package org.arrowcast.apilink.security;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.List;
import java.util.Objects;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.arrowcast.apilink.config.ApiLinkProperties;
import org.arrowcast.apilink.connector.openapi.OpenApiConnector;
import org.arrowcast.apilink.gateway.AuditLogger;
import org.springframework.boot.security.autoconfigure.actuate.web.servlet.EndpointRequest;
import org.springframework.boot.web.server.context.WebServerApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.access.intercept.AuthorizationFilter;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.security.web.util.matcher.RequestMatcher;
import org.springframework.web.context.WebApplicationContext;
import org.springframework.web.context.support.WebApplicationContextUtils;
import org.springframework.web.filter.OncePerRequestFilter;
import tools.jackson.databind.ObjectMapper;

/**
 * Configures three ordered stateless Spring Security filter chains:
 * <ol>
 *     <li>{@code @Order(1)} {@code /mcp/**} — opt-in pre-auth CORS, runtime MCP bearer authentication, origin/body guard, and unknown-tool audit</li>
 *     <li>{@code @Order(2)} {@code /admin/**} — admin introspection and OAuth setup bearer authentication</li>
 *     <li>{@code @Order(3)} catch-all — permits {@code /oauth/launch/*}, {@code /oauth/*\/callback},
 *         and Actuator endpoints strictly on the dedicated management server namespace; denies all else ({@code 403})</li>
 * </ol>
 */
@Configuration(proxyBeanMethods = false)
@EnableWebSecurity
public class SecurityConfig {

    private static final String ROLE_MCP = "ROLE_MCP";
    private static final String ROLE_ADMIN = "ROLE_ADMIN";
    private static final String BEARER_PREFIX = "Bearer ";

    @Bean
    @Order(1)
    public SecurityFilterChain mcpSecurityFilterChain(
            HttpSecurity http,
            ApiLinkProperties properties,
            OpenApiConnector openApiConnector,
            ObjectMapper objectMapper,
            AuditLogger auditLogger
    ) throws Exception {
        McpCorsFilter corsFilter = new McpCorsFilter(
                properties.security().allowedMcpOrigins(),
                auditLogger
        );
        BearerTokenAuthFilter mcpAuthFilter = new BearerTokenAuthFilter(
                properties.security().mcpBearerTokens(), "runtime-token", ROLE_MCP);
        McpRequestGuardFilter requestGuardFilter = new McpRequestGuardFilter(
                properties.security().mcpMaxRequestBytes(),
                properties.security().allowedMcpOrigins(),
                objectMapper,
                auditLogger
        );
        McpAuditFilter auditFilter = new McpAuditFilter(openApiConnector, auditLogger);

        return http
                .securityMatcher("/mcp", "/mcp/**")
                .csrf(AbstractHttpConfigurer::disable)
                .httpBasic(AbstractHttpConfigurer::disable)
                .formLogin(AbstractHttpConfigurer::disable)
                .logout(AbstractHttpConfigurer::disable)
                .sessionManagement(sm -> sm.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .addFilterBefore(corsFilter, UsernamePasswordAuthenticationFilter.class)
                .addFilterAfter(mcpAuthFilter, McpCorsFilter.class)
                .addFilterAfter(requestGuardFilter, AuthorizationFilter.class)
                .addFilterAfter(auditFilter, McpRequestGuardFilter.class)
                .authorizeHttpRequests(auth -> auth.anyRequest().hasAuthority(ROLE_MCP))
                .exceptionHandling(ex -> ex
                        .authenticationEntryPoint((req, res, authEx) ->
                                writeAuthRejection(req, res, auditLogger, HttpStatus.UNAUTHORIZED, "INVALID_MCP_TOKEN"))
                        .accessDeniedHandler((req, res, accessEx) ->
                                writeAuthRejection(req, res, auditLogger, HttpStatus.FORBIDDEN, "MCP_ACCESS_DENIED"))
                )
                .build();
    }

    @Bean
    @Order(2)
    public SecurityFilterChain adminSecurityFilterChain(
            HttpSecurity http,
            ApiLinkProperties properties,
            AuditLogger auditLogger
    ) throws Exception {
        BearerTokenAuthFilter adminAuthFilter = new BearerTokenAuthFilter(
                properties.security().adminBearerTokens(), "admin-token", ROLE_ADMIN);

        return http
                .securityMatcher("/admin", "/admin/**")
                .csrf(AbstractHttpConfigurer::disable)
                .httpBasic(AbstractHttpConfigurer::disable)
                .formLogin(AbstractHttpConfigurer::disable)
                .logout(AbstractHttpConfigurer::disable)
                .sessionManagement(sm -> sm.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .addFilterBefore(adminAuthFilter, UsernamePasswordAuthenticationFilter.class)
                .authorizeHttpRequests(auth -> auth.anyRequest().hasAuthority(ROLE_ADMIN))
                .exceptionHandling(ex -> ex
                        .authenticationEntryPoint((req, res, authEx) ->
                                writeAuthRejection(req, res, auditLogger, HttpStatus.UNAUTHORIZED, "INVALID_ADMIN_TOKEN"))
                        .accessDeniedHandler((req, res, accessEx) ->
                                writeAuthRejection(req, res, auditLogger, HttpStatus.FORBIDDEN, "ADMIN_ACCESS_DENIED"))
                )
                .build();
    }

    @Bean
    @Order(3)
    public SecurityFilterChain publicAndDenyAllSecurityFilterChain(
            HttpSecurity http,
            AuditLogger auditLogger
    ) throws Exception {
        return http
                .csrf(AbstractHttpConfigurer::disable)
                .httpBasic(AbstractHttpConfigurer::disable)
                .formLogin(AbstractHttpConfigurer::disable)
                .logout(AbstractHttpConfigurer::disable)
                .sessionManagement(sm -> sm.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .authorizeHttpRequests(auth -> auth
                        .requestMatchers("/oauth/launch/*", "/oauth/*/callback").permitAll()
                        .requestMatchers(managementEndpointsOnly()).permitAll()
                        .anyRequest().denyAll()
                )
                .exceptionHandling(ex -> ex
                        .authenticationEntryPoint((req, res, authEx) ->
                                writeAuthRejection(req, res, auditLogger, HttpStatus.FORBIDDEN, "ROUTE_DENIED"))
                        .accessDeniedHandler((req, res, accessEx) ->
                                writeAuthRejection(req, res, auditLogger, HttpStatus.FORBIDDEN, "ROUTE_DENIED"))
                )
                .build();
    }

    private static RequestMatcher managementEndpointsOnly() {
        RequestMatcher anyEndpoint = EndpointRequest.toAnyEndpoint();
        return request -> {
            WebApplicationContext wac =
                    WebApplicationContextUtils.getWebApplicationContext(request.getServletContext());
            if (wac == null || !WebServerApplicationContext.hasServerNamespace(wac, "management")) {
                return false;
            }
            return anyEndpoint.matches(request);
        };
    }

    private static void writeAuthRejection(
            HttpServletRequest request,
            HttpServletResponse response,
            AuditLogger auditLogger,
            HttpStatus status,
            String reason
    ) throws IOException {
        String correlationId = request.getHeader("X-Correlation-Id");
        auditLogger.logAuthRejected(request.getRequestURI(), status.value(), reason, correlationId);
        response.setStatus(status.value());
        if (status == HttpStatus.UNAUTHORIZED) {
            response.setHeader(HttpHeaders.WWW_AUTHENTICATE, "Bearer");
        }
        response.setHeader(HttpHeaders.CACHE_CONTROL, "no-store");
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
        response.setCharacterEncoding(StandardCharsets.UTF_8.name());
        response.getWriter().write("{\"error\":\"" + reason + "\"}");
    }

    /**
     * Constant-time Bearer token authentication filter comparing SHA-256 digests via
     * {@link MessageDigest#isEqual(byte[], byte[])} to prevent token-length timing leaks.
     */
    private static final class BearerTokenAuthFilter extends OncePerRequestFilter {

        private final List<byte[]> expectedTokenDigests;
        private final String principal;
        private final SimpleGrantedAuthority authority;

        private BearerTokenAuthFilter(List<String> validTokens, String principal, String role) {
            Objects.requireNonNull(validTokens, "validTokens must not be null");
            this.expectedTokenDigests = validTokens.stream()
                    .filter(t -> t != null && !t.isBlank())
                    .map(BearerTokenAuthFilter::sha256)
                    .toList();
            this.principal = principal;
            this.authority = new SimpleGrantedAuthority(role);
        }

        @Override
        protected void doFilterInternal(
                HttpServletRequest request,
                HttpServletResponse response,
                FilterChain filterChain
        ) throws ServletException, IOException {
            String header = request.getHeader(HttpHeaders.AUTHORIZATION);
            if (header != null && header.regionMatches(true, 0, BEARER_PREFIX, 0, BEARER_PREFIX.length())) {
                String candidate = header.substring(BEARER_PREFIX.length()).trim();
                if (!candidate.isEmpty() && matchesAny(candidate)) {
                    UsernamePasswordAuthenticationToken auth = new UsernamePasswordAuthenticationToken(
                            principal, null, List.of(authority));
                    SecurityContextHolder.getContext().setAuthentication(auth);
                }
            }
            filterChain.doFilter(request, response);
        }

        private boolean matchesAny(String candidate) {
            byte[] candidateDigest = sha256(candidate);
            boolean matched = false;
            for (byte[] expected : expectedTokenDigests) {
                if (MessageDigest.isEqual(candidateDigest, expected)) {
                    matched = true;
                }
            }
            return matched;
        }

        private static byte[] sha256(String value) {
            try {
                return MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8));
            } catch (NoSuchAlgorithmException ex) {
                throw new IllegalStateException("SHA-256 unavailable", ex);
            }
        }
    }
}
