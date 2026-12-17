package org.arrowcast.apilink.admin;

import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Objects;

import jakarta.servlet.http.HttpServletRequest;
import org.arrowcast.apilink.config.ApiLinkProperties;
import org.arrowcast.apilink.connector.openapi.OpenApiConnector;
import org.arrowcast.apilink.connector.openapi.OpenApiOperationSpec;
import org.arrowcast.apilink.security.McpRequestGuardFilter;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Always-on admin introspection controller exposing secret-free metadata about configured
 * services and their active compiled MCP tools under {@code GET /admin/services}.
 * Has zero JDBC or OAuth-vault dependencies so {@code apilink.oauth.enabled=false} stays DB-free.
 */
@RestController
public class AdminServiceController {

    private final ApiLinkProperties properties;
    private final OpenApiConnector openApiConnector;

    public AdminServiceController(ApiLinkProperties properties, OpenApiConnector openApiConnector) {
        this.properties = Objects.requireNonNull(properties, "properties must not be null");
        this.openApiConnector = Objects.requireNonNull(openApiConnector, "openApiConnector must not be null");
    }

    @GetMapping("/admin/services")
    public ResponseEntity<ServicesCatalogResponse> listServices(HttpServletRequest request) {
        String correlationId = McpRequestGuardFilter.resolveCorrelationId(request);
        ApiLinkProperties.DefaultsProperties defaults = properties.defaults();
        ApiLinkProperties.RateLimitProperties defaultRateLimit = defaults.rateLimit();
        boolean piiRedactionEnabled = Boolean.TRUE.equals(defaults.piiRedaction().enabled());

        List<ServiceSummary> services = properties.services().entrySet().stream()
                .sorted(Comparator.comparing(Map.Entry::getKey))
                .map(entry -> toServiceSummary(entry.getKey(), entry.getValue(), defaults, defaultRateLimit, piiRedactionEnabled))
                .toList();

        ServicesCatalogResponse body = new ServicesCatalogResponse(
                properties.schemaVersion(),
                properties.oauth().isEnabled(),
                services
        );

        HttpHeaders headers = new HttpHeaders();
        headers.set(HttpHeaders.CACHE_CONTROL, "no-store");
        headers.set("Referrer-Policy", "no-referrer");
        headers.set("X-Correlation-Id", correlationId);
        return ResponseEntity.ok()
                .headers(headers)
                .body(body);
    }

    private ServiceSummary toServiceSummary(
            String serviceId,
            ApiLinkProperties.ServiceConfig service,
            ApiLinkProperties.DefaultsProperties defaults,
            ApiLinkProperties.RateLimitProperties defaultRateLimit,
            boolean piiRedactionEnabled
    ) {
        Map<String, ApiLinkProperties.ResponseProjectionConfig> projections =
                (service != null && service.expose() != null)
                        ? service.expose().responseProjections()
                        : Map.of();

        List<ToolSummary> tools = openApiConnector.listOperationsForService(serviceId).stream()
                .map(op -> toToolSummary(op, projections.containsKey(op.toolName())))
                .toList();

        String authType = (service != null && service.auth() != null) ? service.auth().type() : null;
        String baseUrl = service != null ? service.baseUrl() : null;
        List<String> allowedHosts = service != null ? List.copyOf(service.allowedHosts()) : List.of();
        String specSha256 = service != null ? service.specSha256() : null;
        List<String> defaultHeaderNames = service != null
                ? service.defaultHeaders().keySet().stream().sorted().toList()
                : List.of();
        int connectTimeoutMs = service != null
                ? service.effectiveConnectTimeoutMs(defaults)
                : defaults.connectTimeoutMs();
        int readTimeoutMs = service != null
                ? service.effectiveReadTimeoutMs(defaults)
                : defaults.readTimeoutMs();
        int maxResponseReturnBytes = service != null
                ? service.effectiveMaxResponseReturnBytes(defaults)
                : defaults.maxResponseReturnBytes();
        ApiLinkProperties.RateLimitProperties effectiveRateLimit = service != null
                ? service.effectiveRateLimit(defaults)
                : defaultRateLimit;
        int extraFieldNamesCount = service != null ? service.extraPiiFieldNamesCount() : 0;
        int extraCustomPatternsCount = service != null ? service.extraPiiCustomPatternsCount() : 0;

        return new ServiceSummary(
                serviceId,
                authType,
                baseUrl,
                allowedHosts,
                specSha256,
                defaultHeaderNames,
                connectTimeoutMs,
                readTimeoutMs,
                maxResponseReturnBytes,
                new RateLimitSummary(
                        effectiveRateLimit.perInstanceReadPerMinute(),
                        effectiveRateLimit.perInstanceWritePerMinute(),
                        effectiveRateLimit.perInstanceWritePerHour()
                ),
                new PiiRedactionSummary(piiRedactionEnabled, extraFieldNamesCount, extraCustomPatternsCount),
                tools.size(),
                tools
        );
    }

    private static ToolSummary toToolSummary(OpenApiOperationSpec op, boolean hasResponseProjection) {
        return new ToolSummary(
                op.toolName(),
                op.actionType().name(),
                op.httpMethod(),
                op.pathTemplate(),
                hasResponseProjection
        );
    }

    public record ServicesCatalogResponse(
            int schemaVersion,
            boolean oauthEnabled,
            List<ServiceSummary> services
    ) {
        public ServicesCatalogResponse {
            services = services == null ? List.of() : List.copyOf(services);
        }
    }

    public record ServiceSummary(
            String serviceId,
            String authType,
            String baseUrl,
            List<String> allowedHosts,
            String specSha256,
            List<String> defaultHeaderNames,
            int connectTimeoutMs,
            int readTimeoutMs,
            int maxResponseReturnBytes,
            RateLimitSummary rateLimit,
            PiiRedactionSummary piiRedaction,
            int activeToolCount,
            List<ToolSummary> tools
    ) {
        public ServiceSummary {
            allowedHosts = allowedHosts == null ? List.of() : List.copyOf(allowedHosts);
            defaultHeaderNames = defaultHeaderNames == null ? List.of() : List.copyOf(defaultHeaderNames);
            tools = tools == null ? List.of() : List.copyOf(tools);
        }
    }

    public record RateLimitSummary(
            int readPerMinute,
            int writePerMinute,
            int writePerHour
    ) {
    }

    public record PiiRedactionSummary(
            boolean enabled,
            int extraFieldNamesCount,
            int extraCustomPatternsCount
    ) {
    }

    public record ToolSummary(
            String toolName,
            String actionType,
            String httpMethod,
            String pathTemplate,
            boolean hasResponseProjection
    ) {
    }
}
