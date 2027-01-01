package io.github.agrosu.apilink.server.admin;

import java.util.List;
import java.util.Objects;

import jakarta.servlet.http.HttpServletRequest;
import io.github.agrosu.apilink.config.ApiLinkProperties;
import io.github.agrosu.apilink.connector.openapi.OpenApiConnector;
import io.github.agrosu.apilink.gateway.AuditLogger;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class AdminServiceController {

	private final AdminServiceCatalogService catalogService;

	@Autowired
	public AdminServiceController(AdminServiceCatalogService catalogService) {
		this.catalogService = Objects.requireNonNull(catalogService, "catalogService must not be null");
	}

	public AdminServiceController(ApiLinkProperties properties, OpenApiConnector openApiConnector) {
		this(new AdminServiceCatalogService(properties, openApiConnector));
	}

	@GetMapping("/admin/services")
	public ResponseEntity<ServicesCatalogResponse> listServices(HttpServletRequest request) {
		String correlationId = AuditLogger
			.resolveCorrelationId(request != null ? request.getHeader("X-Correlation-Id") : null);
		ServicesCatalogResponse body = catalogService.buildCatalog();

		HttpHeaders headers = new HttpHeaders();
		headers.set(HttpHeaders.CACHE_CONTROL, "no-store");
		headers.set("Referrer-Policy", "no-referrer");
		headers.set("X-Correlation-Id", correlationId);
		return ResponseEntity.ok().headers(headers).body(body);
	}

	public record ServicesCatalogResponse(int schemaVersion, boolean oauthEnabled, List<ServiceSummary> services) {
		public ServicesCatalogResponse {
			services = services == null ? List.of() : List.copyOf(services);
		}
	}

	public record ServiceSummary(String serviceId, String authType, String baseUrl, List<String> allowedHosts,
			String specSha256, List<String> defaultHeaderNames, int connectTimeoutMs, int readTimeoutMs,
			int maxResponseReturnBytes, RateLimitSummary rateLimit, PiiRedactionSummary piiRedaction,
			int activeToolCount, List<ToolSummary> tools) {
		public ServiceSummary {
			allowedHosts = allowedHosts == null ? List.of() : List.copyOf(allowedHosts);
			defaultHeaderNames = defaultHeaderNames == null ? List.of() : List.copyOf(defaultHeaderNames);
			tools = tools == null ? List.of() : List.copyOf(tools);
		}
	}

	public record RateLimitSummary(int readPerMinute, int writePerMinute, int writePerHour) {
	}

	public record PiiRedactionSummary(boolean enabled, int extraFieldNamesCount, int extraCustomPatternsCount) {
	}

	public record ToolSummary(String toolName, String actionType, String httpMethod, String pathTemplate,
			boolean hasResponseProjection) {
	}

}
