package io.github.agrosu.apilink.connector.openapi;

import java.net.URI;
import java.time.Clock;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.OptionalLong;
import java.util.Set;

import io.github.agrosu.apilink.config.ApiLinkProperties;
import io.github.agrosu.apilink.http.BoundedStreamReader;
import io.github.agrosu.apilink.http.OutboundHeaderPolicy;
import io.github.agrosu.apilink.http.SharedHttpClientConfig;
import io.github.agrosu.apilink.http.SsrfIpValidator;
import io.github.agrosu.apilink.spi.ApiLinkException;
import io.github.agrosu.apilink.spi.CredentialProvider;
import io.github.agrosu.apilink.spi.ToolCall;
import io.github.agrosu.apilink.spi.ToolDefinition;
import io.github.agrosu.apilink.spi.ToolExecutionOutput;
import org.apache.hc.client5.http.impl.classic.CloseableHttpClient;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClient;
import tools.jackson.databind.ObjectMapper;

@Component
public class OpenApiConnector implements AutoCloseable {

	public static final int MAX_TARGET_URI_BYTES = 8_192;

	public static final String DEFAULT_ACCEPT_HEADER = MediaType.APPLICATION_JSON_VALUE;

	public static final String DEFAULT_USER_AGENT = "ApiLink/0.5";

	private final ApiLinkProperties properties;

	private final Map<String, OpenApiOperationSpec> operationsByToolName;

	private final SharedHttpClientConfig.ServiceRestClients serviceRestClients;

	private final BoundedStreamReader boundedStreamReader;

	private final ObjectMapper objectMapper;

	private final Clock clock;

	private final BoundOpenApiTransport boundTransport;

	public static OpenApiConnector stateless(ApiLinkProperties properties, CloseableHttpClient httpClient,
			SsrfIpValidator validator, BoundedStreamReader reader, ObjectMapper mapper) {
		Objects.requireNonNull(httpClient);
		Objects.requireNonNull(validator);
		return new OpenApiConnector(properties, Map.of(),
				new SharedHttpClientConfig.ServiceRestClients(Map.of(), Map.of()), reader, mapper, Clock.systemUTC(),
				new BoundOpenApiTransport(httpClient, validator.allowLoopback()));
	}

	@Autowired
	public OpenApiConnector(ApiLinkProperties properties, OpenApiCatalogLoader catalogLoader,
			SharedHttpClientConfig.ServiceRestClients serviceRestClients, BoundedStreamReader boundedStreamReader,
			ObjectMapper objectMapper) {
		this(properties, catalogLoader.loadAll(), serviceRestClients, boundedStreamReader, objectMapper,
				Clock.systemUTC());
	}

	public OpenApiConnector(ApiLinkProperties properties, Map<String, OpenApiOperationSpec> operationsByToolName,
			SharedHttpClientConfig.ServiceRestClients serviceRestClients, BoundedStreamReader boundedStreamReader,
			ObjectMapper objectMapper, Clock clock) {
		this(properties, operationsByToolName, serviceRestClients, boundedStreamReader, objectMapper, clock, null);
	}

	private OpenApiConnector(ApiLinkProperties properties, Map<String, OpenApiOperationSpec> operationsByToolName,
			SharedHttpClientConfig.ServiceRestClients serviceRestClients, BoundedStreamReader boundedStreamReader,
			ObjectMapper objectMapper, Clock clock, BoundOpenApiTransport boundTransport) {
		this.boundTransport = boundTransport;
		this.properties = Objects.requireNonNull(properties, "properties must not be null");
		this.operationsByToolName = Map
			.copyOf(Objects.requireNonNull(operationsByToolName, "operationsByToolName must not be null"));
		this.serviceRestClients = Objects.requireNonNull(serviceRestClients, "serviceRestClients must not be null");
		this.boundedStreamReader = Objects.requireNonNull(boundedStreamReader, "boundedStreamReader must not be null");
		this.objectMapper = Objects.requireNonNull(objectMapper, "objectMapper must not be null");
		this.clock = Objects.requireNonNull(clock, "clock must not be null");
	}

	public List<ToolDefinition> listTools() {
		return operationsByToolName.values().stream().map(OpenApiOperationSpec::toToolDefinition).toList();
	}

	public Optional<OpenApiOperationSpec> findOperation(String toolName) {
		if (toolName == null || toolName.isBlank()) {
			return Optional.empty();
		}
		return Optional.ofNullable(operationsByToolName.get(toolName));
	}

	public List<OpenApiOperationSpec> listOperationsForService(String serviceId) {
		if (serviceId == null || serviceId.isBlank()) {
			return List.of();
		}
		return operationsByToolName.values()
			.stream()
			.filter(op -> serviceId.equals(op.serviceId()))
			.sorted(Comparator.comparing(OpenApiOperationSpec::toolName))
			.toList();
	}

	public Set<String> activeToolNames() {
		return operationsByToolName.keySet();
	}

	public void validateCallInputs(ToolCall call) {
		Objects.requireNonNull(call, "call must not be null");
		OpenApiOperationSpec spec = requireRegisteredOperation(call.toolName());
		ApiLinkProperties.ServiceConfig serviceConfig = requireServiceConfig(spec.serviceId());

		Map<String, Object> args = call.arguments();
		OpenApiTargetUriBuilder.buildTargetUri(serviceConfig.baseUrl(), spec, extractSectionMap(args, "path"),
				extractSectionMap(args, "query"));
		OpenApiHeaderBinder.validateAndExtractHeaders(extractSectionMap(args, "headers"), serviceConfig, null);
		if (MediaType.APPLICATION_FORM_URLENCODED_VALUE.equals(spec.requestBodyContentType())
				&& args.containsKey("body")) {
			OpenApiRequestBodyEncoder.encodeForm(args.get("body"));
		}
	}

	public ToolExecutionOutput execute(ToolCall call, CredentialProvider.ResolvedCredential credential) {
		Objects.requireNonNull(call, "call must not be null");
		Objects.requireNonNull(credential, "credential must not be null");

		OpenApiOperationSpec spec = requireRegisteredOperation(call.toolName());
		ApiLinkProperties.ServiceConfig serviceConfig = requireServiceConfig(spec.serviceId());

		Map<String, Object> args = call.arguments();
		URI targetUri = OpenApiTargetUriBuilder.buildTargetUri(serviceConfig.baseUrl(), spec,
				extractSectionMap(args, "path"), extractSectionMap(args, "query"));
		Map<String, String> validatedHeaders = OpenApiHeaderBinder
			.validateAndExtractHeaders(extractSectionMap(args, "headers"), serviceConfig, credential);

		RestClient client = serviceRestClients.openApiClient(spec.serviceId());
		RestClient.RequestBodySpec requestSpec = client.method(HttpMethod.valueOf(spec.httpMethod())).uri(targetUri);
		validatedHeaders.forEach(requestSpec::header);
		requestSpec.header(credential.headerName(), credential.headerValue());

		if (spec.requestBodyContentType() != null && args.containsKey("body")) {
			MediaType contentType = MediaType.parseMediaType(spec.requestBodyContentType());
			byte[] bytes = OpenApiRequestBodyEncoder.encode(spec.requestBodyContentType(), args.get("body"),
					objectMapper);
			requestSpec.contentType(contentType).body(bytes);
		}
		return exchangeBounded(requestSpec, spec.httpMethod());
	}

	public ToolExecutionOutput execute(ValidatedCall validatedCall, CredentialProvider.ResolvedCredential credential,
			OutboundBinding binding) {
		Objects.requireNonNull(validatedCall, "validatedCall must not be null");
		Objects.requireNonNull(credential, "credential must not be null");
		Objects.requireNonNull(binding, "binding must not be null");

		OpenApiOperationSpec spec = resolveValidatedOperation(validatedCall);
		URI targetUri = buildValidatedTargetUri(spec, validatedCall, binding);

		if (boundTransport != null) {
			return boundTransport.exchange(spec.serviceId(), binding,
					client -> executeValidated(client, targetUri, spec, validatedCall, credential, binding));
		}
		return executeValidated(serviceRestClients.openApiClient(spec.serviceId()), targetUri, spec, validatedCall,
				credential, binding);
	}

	@Override
	public void close() {
		if (boundTransport != null) {
			boundTransport.close();
		}
	}

	private OpenApiOperationSpec requireRegisteredOperation(String toolName) {
		OpenApiOperationSpec spec = operationsByToolName.get(toolName);
		if (spec == null) {
			throw ApiLinkException.invalidArguments("Unknown or disabled tool: " + toolName);
		}
		return spec;
	}

	private ApiLinkProperties.ServiceConfig requireServiceConfig(String serviceId) {
		ApiLinkProperties.ServiceConfig serviceConfig = properties.services().get(serviceId);
		if (serviceConfig == null) {
			throw new IllegalStateException("Service configuration missing for: " + serviceId);
		}
		return serviceConfig;
	}

	private OpenApiOperationSpec resolveValidatedOperation(ValidatedCall validatedCall) {
		OpenApiOperationSpec spec = boundTransport == null ? operationsByToolName.get(validatedCall.toolName())
				: validatedCall.operation();
		if (spec == null) {
			throw ApiLinkException.invalidArguments("Unknown or disabled tool: " + validatedCall.toolName());
		}
		boolean identityMismatch = !spec.serviceId().equals(validatedCall.serviceId())
				|| !spec.toolName().equals(validatedCall.toolName())
				|| !spec.invocationIdentity().equals(validatedCall.operationId());
		boolean anonymousMismatch = spec.operationId().isEmpty() && !spec.equals(validatedCall.operation());
		if (identityMismatch || anonymousMismatch) {
			throw ApiLinkException.invalidArguments("Validated operation identity mismatch");
		}
		return spec;
	}

	private static URI buildValidatedTargetUri(OpenApiOperationSpec spec, ValidatedCall validatedCall,
			OutboundBinding binding) {
		Map<String, Object> pathParams = new LinkedHashMap<>(validatedCall.pathParams());
		Map<String, Object> queryParams = new LinkedHashMap<>();
		validatedCall.queryParams()
			.forEach((name, values) -> queryParams.put(name, values.size() == 1 ? values.getFirst() : values));
		URI targetUri = OpenApiTargetUriBuilder.buildTargetUri(binding.validatedOrigin().toString(), spec, pathParams,
				queryParams);
		String targetHost = targetUri.getHost();
		if (targetHost == null || !binding.allowedHosts().contains(targetHost)) {
			throw ApiLinkException.invalidArguments("Outbound target host is not allowed");
		}
		return targetUri;
	}

	private ToolExecutionOutput executeValidated(RestClient client, URI targetUri, OpenApiOperationSpec spec,
			ValidatedCall validatedCall, CredentialProvider.ResolvedCredential credential, OutboundBinding binding) {
		RestClient.RequestBodySpec requestSpec = client.method(HttpMethod.valueOf(spec.httpMethod())).uri(targetUri);
		Map<String, String> headers = OpenApiHeaderBinder
			.validateAndExtractHeaders(new LinkedHashMap<>(validatedCall.allowlistedHeaders()), null, credential);
		headers.forEach(requestSpec::header);
		requestSpec.header(credential.headerName(), credential.headerValue());
		if (binding.idempotencyHeaderName() != null && binding.serverIdempotencyKey() != null) {
			requestSpec.header(binding.idempotencyHeaderName(), binding.serverIdempotencyKey());
		}

		if (validatedCall.bodyContentType() != null) {
			requestSpec.contentType(MediaType.parseMediaType(validatedCall.bodyContentType()))
				.body(validatedCall.canonicalBodyBytes());
		}
		return exchangeBounded(requestSpec, spec.httpMethod());
	}

	private ToolExecutionOutput exchangeBounded(RestClient.RequestBodySpec requestSpec, String httpMethod) {
		int maxReadBytes = properties.defaults().maxResponseReadBytes();
		return requestSpec.exchange((req, res) -> {
			int status = res.getStatusCode().value();
			HttpHeaders responseHeaders = res.getHeaders();
			String contentType = responseHeaders.getFirst(HttpHeaders.CONTENT_TYPE);
			String upstreamRequestId = firstNonBlank(responseHeaders.getFirst("X-Request-Id"),
					responseHeaders.getFirst("X-Correlation-Id"), responseHeaders.getFirst("X-Transaction-Id"));
			OptionalLong retryAfterSeconds = resolveUpstreamRetryAfter(responseHeaders, clock);

			byte[] rawBody = ("HEAD".equals(httpMethod) || status == 204 || status == 304) ? new byte[0]
					: boundedStreamReader.read(res.getBody(), responseHeaders.getContentLength(), maxReadBytes);
			return new ToolExecutionOutput(status, rawBody, contentType, upstreamRequestId, retryAfterSeconds);
		});
	}

	private static OptionalLong resolveUpstreamRetryAfter(HttpHeaders responseHeaders, Clock clock) {
		OptionalLong fromRetryAfter = OutboundHeaderPolicy
			.tryParseRetryAfterSeconds(responseHeaders.getFirst(HttpHeaders.RETRY_AFTER), clock);
		if (fromRetryAfter.isPresent()) {
			return fromRetryAfter;
		}
		String resetHeader = firstNonBlank(responseHeaders.getFirst("X-Rate-Limit-Reset"),
				responseHeaders.getFirst("X-RateLimit-Reset"));
		return OutboundHeaderPolicy.tryParseEpochResetSeconds(resetHeader, clock);
	}

	@SuppressWarnings("unchecked")
	private static Map<String, Object> extractSectionMap(Map<String, Object> args, String section) {
		Object value = args.get(section);
		if (value == null) {
			return Map.of();
		}
		if (value instanceof Map<?, ?> map) {
			return (Map<String, Object>) map;
		}
		throw ApiLinkException.invalidArguments("Argument section '" + section + "' must be an object");
	}

	private static String firstNonBlank(String... candidates) {
		for (String candidate : candidates) {
			if (candidate != null && !candidate.isBlank()) {
				return candidate;
			}
		}
		return "";
	}

}
