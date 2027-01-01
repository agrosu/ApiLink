package io.github.agrosu.apilink.server.admin;

import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Objects;

import io.github.agrosu.apilink.config.ApiLinkProperties;
import io.github.agrosu.apilink.connector.openapi.OpenApiConnector;
import io.github.agrosu.apilink.connector.openapi.OpenApiOperationSpec;
import org.springframework.stereotype.Service;

@Service
public class AdminServiceCatalogService {

	private final ApiLinkProperties properties;

	private final OpenApiConnector openApiConnector;

	public AdminServiceCatalogService(ApiLinkProperties properties, OpenApiConnector openApiConnector) {
		this.properties = Objects.requireNonNull(properties, "properties must not be null");
		this.openApiConnector = Objects.requireNonNull(openApiConnector, "openApiConnector must not be null");
	}

	public AdminServiceController.ServicesCatalogResponse buildCatalog() {
		ApiLinkProperties.DefaultsProperties defaults = properties.defaults();
		ApiLinkProperties.RateLimitProperties defaultRateLimit = defaults.rateLimit();
		boolean piiRedactionEnabled = Boolean.TRUE.equals(defaults.piiRedaction().enabled());

		List<AdminServiceController.ServiceSummary> services = properties.services()
			.entrySet()
			.stream()
			.sorted(Comparator.comparing(Map.Entry::getKey))
			.map(entry -> toServiceSummary(entry.getKey(), entry.getValue(), defaults, defaultRateLimit,
					piiRedactionEnabled))
			.toList();

		return new AdminServiceController.ServicesCatalogResponse(properties.schemaVersion(),
				properties.oauth().isEnabled(), services);
	}

	private AdminServiceController.ServiceSummary toServiceSummary(String serviceId,
			ApiLinkProperties.ServiceConfig service, ApiLinkProperties.DefaultsProperties defaults,
			ApiLinkProperties.RateLimitProperties defaultRateLimit, boolean piiRedactionEnabled) {
		Map<String, ApiLinkProperties.ResponseProjectionConfig> projections = (service != null
				&& service.expose() != null) ? service.expose().responseProjections() : Map.of();

		List<AdminServiceController.ToolSummary> tools = openApiConnector.listOperationsForService(serviceId)
			.stream()
			.map(op -> toToolSummary(op, projections.containsKey(op.toolName())))
			.toList();

		String authType = (service != null && service.auth() != null) ? service.auth().type() : null;
		String baseUrl = service != null ? service.baseUrl() : null;
		List<String> allowedHosts = service != null ? List.copyOf(service.allowedHosts()) : List.of();
		String specSha256 = service != null ? service.specSha256() : null;
		List<String> defaultHeaderNames = service != null ? service.defaultHeaders().keySet().stream().sorted().toList()
				: List.of();
		int connectTimeoutMs = service != null ? service.effectiveConnectTimeoutMs(defaults)
				: defaults.connectTimeoutMs();
		int readTimeoutMs = service != null ? service.effectiveReadTimeoutMs(defaults) : defaults.readTimeoutMs();
		int maxResponseReturnBytes = service != null ? service.effectiveMaxResponseReturnBytes(defaults)
				: defaults.maxResponseReturnBytes();
		ApiLinkProperties.RateLimitProperties effectiveRateLimit = service != null
				? service.effectiveRateLimit(defaults) : defaultRateLimit;
		int extraFieldNamesCount = service != null ? service.extraPiiFieldNamesCount() : 0;
		int extraCustomPatternsCount = service != null ? service.extraPiiCustomPatternsCount() : 0;

		return new AdminServiceController.ServiceSummary(serviceId, authType, baseUrl, allowedHosts, specSha256,
				defaultHeaderNames, connectTimeoutMs, readTimeoutMs, maxResponseReturnBytes,
				new AdminServiceController.RateLimitSummary(effectiveRateLimit.perInstanceReadPerMinute(),
						effectiveRateLimit.perInstanceWritePerMinute(), effectiveRateLimit.perInstanceWritePerHour()),
				new AdminServiceController.PiiRedactionSummary(piiRedactionEnabled, extraFieldNamesCount,
						extraCustomPatternsCount),
				tools.size(), tools);
	}

	private static AdminServiceController.ToolSummary toToolSummary(OpenApiOperationSpec op,
			boolean hasResponseProjection) {
		return new AdminServiceController.ToolSummary(op.toolName(), op.actionType().name(), op.httpMethod(),
				op.pathTemplate(), hasResponseProjection);
	}

}
