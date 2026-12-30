package io.github.agrosu.apilink.connector.openapi;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.time.Duration;
import java.util.Set;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import com.sun.net.httpserver.HttpServer;
import org.apache.hc.client5.http.impl.classic.CloseableHttpClient;
import io.github.agrosu.apilink.config.ApiLinkProperties;
import io.github.agrosu.apilink.http.BoundedStreamReader;
import io.github.agrosu.apilink.http.ResponseTooLargeException;
import io.github.agrosu.apilink.http.SharedHttpClientConfig;
import io.github.agrosu.apilink.http.SsrfIpValidator;
import io.github.agrosu.apilink.http.SsrfValidatingDnsResolver;
import io.github.agrosu.apilink.spi.ApiLinkException;
import io.github.agrosu.apilink.spi.CredentialProvider;
import io.github.agrosu.apilink.spi.ExecutionContext;
import io.github.agrosu.apilink.spi.ToolCall;
import io.github.agrosu.apilink.spi.ToolExecutionOutput;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.core.io.DefaultResourceLoader;
import tools.jackson.databind.ObjectMapper;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class OpenApiConnectorTest {

	private static final String FIXTURE_PATH = "classpath:specs/complex-oas31-fixture.yaml";

	private static final Clock FIXED_CLOCK = Clock.fixed(Instant.parse("2026-11-30T12:00:00Z"), ZoneOffset.UTC);

	private static final CredentialProvider.ResolvedCredential STATIC_CREDENTIAL = new CredentialProvider.ResolvedCredential(
			"X-Api-Key", "secret-static-token", null);

	private static final ExecutionContext TEST_CONTEXT = new ExecutionContext("default", "MCP_CLIENT", "runtime-token",
			"corr-1", "mcp-1", "req-1");

	private static String fixtureSha256;

	private HttpServer server;

	private CloseableHttpClient oauthHttpClient;

	private CloseableHttpClient openApiHttpClient;

	private OpenApiConnector connector;

	private final AtomicInteger requestCount = new AtomicInteger();

	private final AtomicReference<String> lastMethod = new AtomicReference<>();

	private final AtomicReference<String> lastRawUri = new AtomicReference<>();

	private final AtomicReference<String> lastContentType = new AtomicReference<>();

	private final AtomicReference<String> lastAuthHeader = new AtomicReference<>();

	private final AtomicReference<String> lastTenantHeader = new AtomicReference<>();

	private final AtomicReference<List<String>> lastAcceptHeaders = new AtomicReference<>();

	private final AtomicReference<List<String>> lastUserAgentHeaders = new AtomicReference<>();

	private final AtomicReference<String> lastApiVersionHeader = new AtomicReference<>();

	private final AtomicReference<String> lastBody = new AtomicReference<>();

	@BeforeAll
	static void computeFixtureSha() throws Exception {
		byte[] bytes = Files.readAllBytes(Path.of("src/test/resources/specs/complex-oas31-fixture.yaml"));
		fixtureSha256 = OpenApiCatalogLoader.sha256Hex(bytes);
	}

	@BeforeEach
	void setUp() throws Exception {
		requestCount.set(0);
		server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);

		server.createContext("/categories/", exchange -> {
			recordRequest(exchange);
			String path = exchange.getRequestURI().getRawPath();
			if (path.endsWith("/rate-limited-delta")) {
				exchange.getResponseHeaders().set("Content-Type", "application/json");
				exchange.getResponseHeaders().set("Retry-After", "42");
				exchange.getResponseHeaders().set("X-Request-Id", "req-delta-429");
				respond(exchange, 429, "{\"error\":\"too_many_requests\"}".getBytes(StandardCharsets.UTF_8));
				return;
			}
			if (path.endsWith("/rate-limited-date")) {
				exchange.getResponseHeaders().set("Content-Type", "application/json");
				exchange.getResponseHeaders().set("Retry-After", "Mon, 30 Nov 2026 12:01:30 GMT");
				exchange.getResponseHeaders().set("X-Correlation-Id", "corr-date-429");
				respond(exchange, 429, "{\"error\":\"too_many_requests\"}".getBytes(StandardCharsets.UTF_8));
				return;
			}
			if (path.endsWith("/rate-limited-reset")) {
				exchange.getResponseHeaders().set("Content-Type", "application/json");
				long resetEpoch = FIXED_CLOCK.instant().getEpochSecond() + 125L;
				exchange.getResponseHeaders().set("X-Rate-Limit-Reset", String.valueOf(resetEpoch));
				exchange.getResponseHeaders().set("X-Transaction-Id", "txn-reset-429");
				respond(exchange, 429, "{\"error\":\"rate_limit_exceeded\"}".getBytes(StandardCharsets.UTF_8));
				return;
			}
			if (path.endsWith("/oversized")) {
				exchange.getResponseHeaders().set("Content-Type", "application/json");
				byte[] oversized = new byte[1_048_576 + 1];
				java.util.Arrays.fill(oversized, (byte) 'a');
				respond(exchange, 200, oversized);
				return;
			}
			exchange.getResponseHeaders().set("Content-Type", "application/json");
			exchange.getResponseHeaders().set("X-Request-Id", "req-cat-200");
			respond(exchange, 200, "{\"id\":\"cat-1\"}".getBytes(StandardCharsets.UTF_8));
		});

		server.createContext("/catalog/search", exchange -> {
			recordRequest(exchange);
			exchange.getResponseHeaders().set("Content-Type", "application/json");
			respond(exchange, 200, "{\"results\":[]}".getBytes(StandardCharsets.UTF_8));
		});

		server.createContext("/forms/submit", exchange -> {
			recordRequest(exchange);
			exchange.getResponseHeaders().set("Content-Type", "application/json");
			respond(exchange, 200, "{\"accepted\":true}".getBytes(StandardCharsets.UTF_8));
		});

		server.createContext("/head-large", exchange -> {
			recordRequest(exchange);
			exchange.getResponseHeaders().set("Content-Type", "application/octet-stream");
			exchange.getResponseHeaders().set("Content-Length", "5000000");
			exchange.sendResponseHeaders(200, -1);
			exchange.close();
		});

		server.createContext("/v2/posts", exchange -> {
			recordRequest(exchange);
			exchange.getResponseHeaders().set("Content-Type", "application/json");
			respond(exchange, 200, "{\"data\":[]}".getBytes(StandardCharsets.UTF_8));
		});

		server.start();

		String baseUrl = "http://127.0.0.1:" + server.getAddress().getPort();
		ApiLinkProperties props = buildProperties(baseUrl);

		SsrfValidatingDnsResolver dnsResolver = new SsrfValidatingDnsResolver(new SsrfIpValidator(true));
		oauthHttpClient = SharedHttpClientConfig.buildOAuthHttpClient(dnsResolver);
		openApiHttpClient = SharedHttpClientConfig.buildOpenApiHttpClient(dnsResolver, props);
		SharedHttpClientConfig.ServiceRestClients clients = SharedHttpClientConfig
			.buildServiceRestClients(oauthHttpClient, openApiHttpClient, props, true);

		OpenApiCatalogLoader loader = new OpenApiCatalogLoader(props, new DefaultResourceLoader());
		connector = new OpenApiConnector(props, loader.loadAll(), clients, new BoundedStreamReader(),
				new ObjectMapper(), FIXED_CLOCK);
	}

	@Test
	void dispatchesValidatedOperationWithoutStartupMaps() {
		var properties = new ApiLinkProperties(1, null, null, null, Map.of());
		var mapper = new ObjectMapper();
		var operation = connector.findOperation("catalog__getCategory").orElseThrow();
		var call = call(operation.toolName(), Map.of("path", Map.of("categoryId", "cat-1"), "query",
				Map.of("includeArchived", true), "headers", Map.of("X-Tenant-Hint", "eu-west")));
		var validated = new DefaultOpenApiInputValidator(mapper).validate(operation, call);
		var origin = URI.create("http://127.0.0.1:" + server.getAddress().getPort());
		var timeout = Duration.ofSeconds(2);
		var binding = new OutboundBinding(origin, Set.of(origin.getHost()), timeout, timeout, timeout, null, null);
		var stateless = OpenApiConnector.stateless(properties, openApiHttpClient, new SsrfIpValidator(true),
				new BoundedStreamReader(), mapper);
		assertThat(stateless.listTools()).isEmpty();
		assertThat(stateless.execute(validated, STATIC_CREDENTIAL, binding).statusCode()).isEqualTo(200);
		assertThat(lastRawUri.get()).isEqualTo("/categories/cat-1?includeArchived=true");
		assertThat(lastTenantHeader.get()).isEqualTo("eu-west");
		var production = OpenApiConnector.stateless(properties, openApiHttpClient, new SsrfIpValidator(false),
				new BoundedStreamReader(), mapper);
		assertThatThrownBy(() -> production.execute(validated, STATIC_CREDENTIAL, binding))
			.isInstanceOf(io.github.agrosu.apilink.http.SsrfBlockedException.class);
		assertThat(requestCount.get()).isOne();
	}

	@Test
	void dispatchesValidatedPathSelectedOperationWithoutAnOperationId() {
		var mapper = new ObjectMapper();
		var catalogOperation = connector.findOperation("catalog__getCategory").orElseThrow();
		var operation = new OpenApiOperationSpec(catalogOperation.toolName(), catalogOperation.serviceId(),
				catalogOperation.description(), catalogOperation.method(), catalogOperation.pathTemplate(),
				catalogOperation.actionType(), catalogOperation.parameters(), catalogOperation.requestBodyContentType(),
				catalogOperation.requestBodyRequired(), catalogOperation.inputJsonSchema());
		var call = call(operation.toolName(),
				Map.of("path", Map.of("categoryId", "cat-1"), "query", Map.of("includeArchived", false)));
		var validated = new DefaultOpenApiInputValidator(mapper).validate(operation, call);
		var origin = URI.create("http://127.0.0.1:" + server.getAddress().getPort());
		var timeout = Duration.ofSeconds(2);
		var binding = new OutboundBinding(origin, Set.of(origin.getHost()), timeout, timeout, timeout, null, null);
		var stateless = OpenApiConnector.stateless(new ApiLinkProperties(1, null, null, null, Map.of()),
				openApiHttpClient, new SsrfIpValidator(true), new BoundedStreamReader(), mapper);

		assertThat(validated.operationId()).isEqualTo("GET " + operation.pathTemplate());
		assertThat(stateless.execute(validated, STATIC_CREDENTIAL, binding).statusCode()).isEqualTo(200);
		assertThat(lastRawUri.get()).isEqualTo("/categories/cat-1?includeArchived=false");
	}

	@AfterEach
	void tearDown() throws Exception {
		if (server != null) {
			server.stop(0);
		}
		if (oauthHttpClient != null) {
			oauthHttpClient.close();
		}
		if (openApiHttpClient != null) {
			openApiHttpClient.close();
		}
	}

	@Test
	void totalTimeoutAppliesWhileReadingATricklingBody() {
		server.createContext("/slow", exchange -> {
			try (exchange) {
				exchange.sendResponseHeaders(200, 0);
				var body = exchange.getResponseBody();
				for (int i = 0; i < 60; i++) {
					body.write('x');
					body.flush();
					Thread.sleep(Duration.ofMillis(40));
				}
			}
			catch (InterruptedException ex) {
				Thread.currentThread().interrupt();
			}
		});
		var mapper = new ObjectMapper();
		var validator = new DefaultOpenApiInputValidator(mapper);
		var operation = new OpenApiOperationSpec("slow", "catalog__slow", "catalog", "", "", "GET", "/slow",
				io.github.agrosu.apilink.spi.ActionType.READ, List.of(), null, false, Map.of("type", "object"));
		var validated = validator.validate(operation, call(operation.toolName(), Map.of()));
		var origin = URI.create("http://127.0.0.1:" + server.getAddress().getPort());
		var phaseTimeout = Duration.ofSeconds(2);
		var binding = new OutboundBinding(origin, Set.of(origin.getHost()), phaseTimeout, phaseTimeout,
				Duration.ofMillis(750), null, null);
		try (var stateless = OpenApiConnector.stateless(new ApiLinkProperties(1, null, null, null, Map.of()),
				openApiHttpClient, new SsrfIpValidator(true), new BoundedStreamReader(), mapper)) {
			assertThatThrownBy(() -> stateless.execute(validated, STATIC_CREDENTIAL, binding))
				.isInstanceOf(org.springframework.web.client.ResourceAccessException.class)
				.hasMessageContaining("total timeout");

			var fast = connector.findOperation("catalog__getCategory").orElseThrow();
			var fastCall = call(fast.toolName(),
					Map.of("path", Map.of("categoryId", "cat-1"), "query", Map.of("includeArchived", false)));
			var fastBinding = new OutboundBinding(origin, Set.of(origin.getHost()), phaseTimeout, phaseTimeout,
					phaseTimeout, null, null);
			assertThat(
					stateless.execute(validator.validate(fast, fastCall), STATIC_CREDENTIAL, fastBinding).statusCode())
				.isEqualTo(200);
		}
	}

	@Test
	void ignoresSpecServersAndDispatchesToConfiguredBaseUrlWithRfc3986Encoding() {
		ToolCall call = call("catalog__getCategory", Map.of("path", Map.of("categoryId", "cat 123"), "query",
				Map.of("includeArchived", true), "headers", Map.of("X-Tenant-Hint", "eu-west")));

		ToolExecutionOutput out = connector.execute(call, STATIC_CREDENTIAL);

		assertThat(out.statusCode()).isEqualTo(200);
		assertThat(out.upstreamRequestId()).isEqualTo("req-cat-200");
		assertThat(out.retryAfterSeconds()).isEmpty();
		assertThat(new String(out.rawBodyBytes(), StandardCharsets.UTF_8)).isEqualTo("{\"id\":\"cat-1\"}");

		assertThat(lastMethod.get()).isEqualTo("GET");
		assertThat(lastRawUri.get()).isEqualTo("/categories/cat%20123?includeArchived=true");
		assertThat(lastAuthHeader.get()).isEqualTo("secret-static-token");
		assertThat(lastTenantHeader.get()).isEqualTo("eu-west");
	}

	@Test
	void encodesApplicationJsonAndFormUrlEncodedBodies() {
		ToolCall jsonCall = call("catalog__searchCatalog",
				Map.of("body", Map.of("correlationTag", "t-1", "slug", "books")));
		ToolExecutionOutput jsonOut = connector.execute(jsonCall, STATIC_CREDENTIAL);
		assertThat(jsonOut.statusCode()).isEqualTo(200);
		assertThat(lastMethod.get()).isEqualTo("POST");
		assertThat(lastContentType.get()).startsWith("application/json");
		assertThat(lastBody.get()).contains("\"correlationTag\":\"t-1\"").contains("\"slug\":\"books\"");

		ToolCall formCall = call("catalog__submitForm", Map.of("body", Map.of("code", "PROMO 2026", "quantity", 3)));
		ToolExecutionOutput formOut = connector.execute(formCall, STATIC_CREDENTIAL);
		assertThat(formOut.statusCode()).isEqualTo(200);
		assertThat(lastMethod.get()).isEqualTo("POST");
		assertThat(lastContentType.get()).startsWith("application/x-www-form-urlencoded");
		assertThat(lastBody.get()).contains("code=PROMO+2026").contains("quantity=3");

		var mapper = new ObjectMapper();
		var validator = new DefaultOpenApiInputValidator(mapper);
		var origin = URI.create("http://127.0.0.1:" + server.getAddress().getPort());
		var timeout = Duration.ofSeconds(2);
		var binding = new OutboundBinding(origin, Set.of(origin.getHost()), timeout, timeout, timeout, null, null);
		try (var stateless = OpenApiConnector.stateless(new ApiLinkProperties(1, null, null, null, Map.of()),
				openApiHttpClient, new SsrfIpValidator(true), new BoundedStreamReader(), mapper)) {
			for (ToolCall call : List.of(jsonCall, formCall)) {
				var operation = connector.findOperation(call.toolName()).orElseThrow();
				connector.execute(call, STATIC_CREDENTIAL);
				String legacyBody = lastBody.get();
				String legacyContentType = lastContentType.get();

				assertThat(
						stateless.execute(validator.validate(operation, call), STATIC_CREDENTIAL, binding).statusCode())
					.isEqualTo(200);
				assertThat(lastBody.get()).isEqualTo(legacyBody);
				assertThat(lastContentType.get()).isEqualTo(legacyContentType);
			}
		}
	}

	@ParameterizedTest
	@ValueSource(strings = { "", ".", "../admin", "a/b", "a%2fb", "a%2Fb", "a%2eb", "a\\b", "a%5cb", "a%00b", "a#frag",
			"a?k=v", "user@evil", "line1\r\nline2", "null\0byte", "tab\tchar", "esc\u001bchar", "del\u007fchar" })
	void rejectsPathTraversalAndInjectionDelimiters(String maliciousValue) {
		ToolCall pathCall = call("catalog__getCategory",
				Map.of("path", Map.of("categoryId", maliciousValue), "query", Map.of("includeArchived", false)));
		assertThatThrownBy(() -> connector.execute(pathCall, STATIC_CREDENTIAL)).isInstanceOf(ApiLinkException.class)
			.satisfies(ex -> assertThat(((ApiLinkException) ex).errorCode())
				.isEqualTo(ApiLinkException.ErrorCode.INVALID_ARGUMENTS));

		assertThat(requestCount.get()).isZero();
	}

	@ParameterizedTest
	@ValueSource(strings = { "a%00b", "line1\r\nline2", "line1\rline2", "line1\nline2", "null\0byte" })
	void rejectsCrLfAndNullBytesInQueryValues(String maliciousQueryValue) {
		ToolCall queryCall = call("catalog__getCategory", Map.of("path", Map.of("categoryId", "safe-id"), "query",
				Map.of("includeArchived", maliciousQueryValue)));
		assertThatThrownBy(() -> connector.execute(queryCall, STATIC_CREDENTIAL)).isInstanceOf(ApiLinkException.class)
			.satisfies(ex -> assertThat(((ApiLinkException) ex).errorCode())
				.isEqualTo(ApiLinkException.ErrorCode.INVALID_ARGUMENTS));

		assertThat(requestCount.get()).isZero();
	}

	@Test
	void acceptsAndRfc3986EncodesLegitimateSpecialCharsInQueryParams() {
		ToolCall emailCall = call("catalog__getCategory",
				Map.of("path", Map.of("categoryId", "cat-1"), "query", Map.of("includeArchived", "alice@example.com")));
		assertThat(connector.execute(emailCall, STATIC_CREDENTIAL).statusCode()).isEqualTo(200);
		assertThat(lastRawUri.get()).isEqualTo("/categories/cat-1?includeArchived=alice%40example.com");

		ToolCall tzCall = call("catalog__getCategory",
				Map.of("path", Map.of("categoryId", "cat-1"), "query", Map.of("includeArchived", "America/Chicago")));
		assertThat(connector.execute(tzCall, STATIC_CREDENTIAL).statusCode()).isEqualTo(200);
		assertThat(lastRawUri.get()).isEqualTo("/categories/cat-1?includeArchived=America%2FChicago");

		ToolCall questionCall = call("catalog__getCategory",
				Map.of("path", Map.of("categoryId", "cat-1"), "query", Map.of("includeArchived", "a?k=v")));
		assertThat(connector.execute(questionCall, STATIC_CREDENTIAL).statusCode()).isEqualTo(200);
		assertThat(lastRawUri.get()).isEqualTo("/categories/cat-1?includeArchived=a%3Fk%3Dv");

		ToolCall hashCall = call("catalog__getCategory",
				Map.of("path", Map.of("categoryId", "cat-1"), "query", Map.of("includeArchived", "a#frag")));
		assertThat(connector.execute(hashCall, STATIC_CREDENTIAL).statusCode()).isEqualTo(200);
		assertThat(lastRawUri.get()).isEqualTo("/categories/cat-1?includeArchived=a%23frag");
	}

	@ParameterizedTest
	@ValueSource(strings = { "Authorization", "authorization", "Host", "Cookie", "Forwarded", "forwarded",
			"Transfer-Encoding", "Content-Length", "Connection", "TE", "Proxy-Authorization", "Accept-Encoding",
			"accept-encoding", "X-Forwarded-For", "X-Forwarded-Host", "X-Api-Key" })
	void rejectsForbiddenHopByHopAndConfiguredStaticHeaders(String forbiddenHeader) {
		ToolCall call = call("catalog__getCategory", Map.of("path", Map.of("categoryId", "cat-1"), "query",
				Map.of("includeArchived", false), "headers", Map.of(forbiddenHeader, "injected")));

		assertThatThrownBy(() -> connector.execute(call, STATIC_CREDENTIAL)).isInstanceOf(ApiLinkException.class)
			.satisfies(ex -> assertThat(((ApiLinkException) ex).errorCode())
				.isEqualTo(ApiLinkException.ErrorCode.INVALID_ARGUMENTS));
		assertThat(requestCount.get()).isZero();
	}

	@ParameterizedTest
	@ValueSource(strings = { "tenant\r\nX-Evil: 1", "tenant\0null", "tenant\u001besc", "tenant\u007fdel" })
	void rejectsCrLfAndControlCharsInCustomHeaderValues(String badHeaderValue) {
		ToolCall call = call("catalog__getCategory", Map.of("path", Map.of("categoryId", "cat-1"), "query",
				Map.of("includeArchived", false), "headers", Map.of("X-Tenant-Hint", badHeaderValue)));

		assertThatThrownBy(() -> connector.execute(call, STATIC_CREDENTIAL)).isInstanceOf(ApiLinkException.class)
			.satisfies(ex -> assertThat(((ApiLinkException) ex).errorCode())
				.isEqualTo(ApiLinkException.ErrorCode.INVALID_ARGUMENTS));
		assertThat(requestCount.get()).isZero();
	}

	@Test
	void headRequestWithLargeContentLengthDoesNotFailWithResponseTooLarge() {
		String validBase = "http://127.0.0.1:" + server.getAddress().getPort();
		SharedHttpClientConfig.ServiceRestClients clients = SharedHttpClientConfig
			.buildServiceRestClients(oauthHttpClient, openApiHttpClient, buildProperties(validBase), true);
		OpenApiOperationSpec headOp = new OpenApiOperationSpec("catalog__headLarge", "catalog", "Head large resource",
				"HEAD", "/head-large", io.github.agrosu.apilink.spi.ActionType.READ, List.of(), null, false, Map.of());
		OpenApiConnector headConnector = new OpenApiConnector(buildProperties(validBase),
				Map.of("catalog__headLarge", headOp), clients, new BoundedStreamReader(), new ObjectMapper(),
				FIXED_CLOCK);

		ToolExecutionOutput out = headConnector.execute(call("catalog__headLarge", Map.of()), STATIC_CREDENTIAL);
		assertThat(out.statusCode()).isEqualTo(200);
		assertThat(out.rawBodyBytes()).isEmpty();
		assertThat(lastMethod.get()).isEqualTo("HEAD");
	}

	@Test
	void validatesFormUrlEncodedBodyAndRejectsNestedObjectsInValidateCallInputs() {
		ToolCall nestedObjCall = call("catalog__submitForm", Map.of("body", Map.of("code", Map.of("nested", "bad"))));
		assertThatThrownBy(() -> connector.validateCallInputs(nestedObjCall)).isInstanceOf(ApiLinkException.class)
			.satisfies(ex -> assertThat(((ApiLinkException) ex).errorCode())
				.isEqualTo(ApiLinkException.ErrorCode.INVALID_ARGUMENTS));

		ToolCall nestedListCall = call("catalog__submitForm",
				Map.of("body", Map.of("tags", List.of(Map.of("k", "v")))));
		assertThatThrownBy(() -> connector.validateCallInputs(nestedListCall)).isInstanceOf(ApiLinkException.class)
			.satisfies(ex -> assertThat(((ApiLinkException) ex).errorCode())
				.isEqualTo(ApiLinkException.ErrorCode.INVALID_ARGUMENTS));

		assertThat(requestCount.get()).isZero();
	}

	@Test
	void parses429RetryAfterDeltaAndHttpDateAndExtractsUpstreamRequestId() {
		ToolCall deltaCall = call("catalog__getCategory",
				Map.of("path", Map.of("categoryId", "rate-limited-delta"), "query", Map.of("includeArchived", false)));
		ToolExecutionOutput deltaOut = connector.execute(deltaCall, STATIC_CREDENTIAL);
		assertThat(deltaOut.statusCode()).isEqualTo(429);
		assertThat(deltaOut.upstreamRequestId()).isEqualTo("req-delta-429");
		assertThat(deltaOut.retryAfterSeconds()).hasValue(42L);

		ToolCall dateCall = call("catalog__getCategory",
				Map.of("path", Map.of("categoryId", "rate-limited-date"), "query", Map.of("includeArchived", false)));
		ToolExecutionOutput dateOut = connector.execute(dateCall, STATIC_CREDENTIAL);
		assertThat(dateOut.statusCode()).isEqualTo(429);
		assertThat(dateOut.upstreamRequestId()).isEqualTo("corr-date-429");
		assertThat(dateOut.retryAfterSeconds()).hasValue(90L);

		ToolCall resetCall = call("catalog__getCategory",
				Map.of("path", Map.of("categoryId", "rate-limited-reset"), "query", Map.of("includeArchived", false)));
		ToolExecutionOutput resetOut = connector.execute(resetCall, STATIC_CREDENTIAL);
		assertThat(resetOut.statusCode()).isEqualTo(429);
		assertThat(resetOut.upstreamRequestId()).isEqualTo("txn-reset-429");
		assertThat(resetOut.retryAfterSeconds()).hasValue(125L);
	}

	@Test
	void serializesExplodeFalseQueryArraysEnforcesMaxUriLengthAppliesDefaultHeadersAndPlusJsonBody() {
		String baseUrl = "http://127.0.0.1:" + server.getAddress().getPort();
		ApiLinkProperties.AuthConfig auth = new ApiLinkProperties.AuthConfig(
				ApiLinkProperties.AuthConfig.TYPE_STATIC_HEADER, null, null, null, null, null, null, null, null, null,
				null, null, "X-Api-Key", "", "secret-static-token");
		ApiLinkProperties.ServiceConfig customService = new ApiLinkProperties.ServiceConfig(FIXTURE_PATH, fixtureSha256,
				baseUrl, List.of("127.0.0.1"), 3000, 15000, auth,
				new ApiLinkProperties.ExposeConfig(List.of("listPosts"), List.of(), List.of()),
				Map.of("accept", "application/vnd.custom+json", "X-Api-Version", "2026-12-01"), null, null, null);
		ApiLinkProperties props = new ApiLinkProperties(1,
				new ApiLinkProperties.SecurityProperties(List.of("m".repeat(32)), List.of("a".repeat(32)), 65536,
						List.of()),
				new ApiLinkProperties.OAuthProperties(false, "", 300, 30, "v1", Map.of()),
				ApiLinkProperties.DefaultsProperties.standard(), Map.of("catalog", customService));
		SharedHttpClientConfig.ServiceRestClients clients = SharedHttpClientConfig
			.buildServiceRestClients(oauthHttpClient, openApiHttpClient, props, true);

		OpenApiOperationSpec listPostsOp = new OpenApiOperationSpec("catalog__listPosts", "catalog", "List posts",
				"GET", "/v2/posts", io.github.agrosu.apilink.spi.ActionType.READ,
				List.of(new OpenApiParameterSpec("post.fields", "query", false, Map.of("type", "array"), "form", false),
						new OpenApiParameterSpec("tags", "query", false, Map.of("type", "array"), "form", true),
						new OpenApiParameterSpec("empty", "query", false, Map.of("type", "array"), "form", false)),
				null, false, Map.of());
		OpenApiOperationSpec patchPostOp = new OpenApiOperationSpec("catalog__patchPost", "catalog", "Patch post",
				"PATCH", "/v2/posts", io.github.agrosu.apilink.spi.ActionType.WRITE, List.of(),
				"application/merge-patch+json", true, Map.of());

		OpenApiConnector customConnector = new OpenApiConnector(props,
				Map.of("catalog__listPosts", listPostsOp, "catalog__patchPost", patchPostOp), clients,
				new BoundedStreamReader(), new ObjectMapper(), FIXED_CLOCK);

		// 1. explode: false joins individually RFC-3986-encoded elements with literal ','
		// (NOT %2C); empty list omitted
		ToolCall queryCall = call("catalog__listPosts",
				Map.of("query",
						new java.util.LinkedHashMap<>(Map.of("post.fields", List.of("created_at", "author id", "a,b"),
								"tags", List.of("news", "tech"), "empty", List.of()))));
		ToolExecutionOutput out = customConnector.execute(queryCall, STATIC_CREDENTIAL);
		assertThat(out.statusCode()).isEqualTo(200);
		assertThat(lastRawUri.get()).contains("post.fields=created_at,author%20id,a%2Cb")
			.contains("tags=news&tags=tech")
			.doesNotContain("empty=");

		// 2. Default headers: Accept deduplicated (custom replaces built-in), built-in
		// User-Agent sent, custom version sent
		assertThat(lastAcceptHeaders.get()).containsExactly("application/vnd.custom+json");
		assertThat(lastUserAgentHeaders.get()).containsExactly("ApiLink/0.5");
		assertThat(lastApiVersionHeader.get()).isEqualTo("2026-12-01");

		// 3. Runtime caller attempting to override configured service default header
		// fails closed
		ToolCall overrideAttempt = call("catalog__listPosts", Map.of("headers", Map.of("x-api-version", "1999-01-01")));
		assertThatThrownBy(() -> customConnector.validateCallInputs(overrideAttempt))
			.isInstanceOf(ApiLinkException.class)
			.satisfies(ex -> assertThat(((ApiLinkException) ex).errorCode())
				.isEqualTo(ApiLinkException.ErrorCode.INVALID_ARGUMENTS));

		// 4. Resolved URI exceeding 8192 bytes fails closed with INVALID_ARGUMENTS before
		// HTTP
		int countBefore = requestCount.get();
		ToolCall hugeUriCall = call("catalog__listPosts",
				Map.of("query", Map.of("q", "a".repeat(OpenApiConnector.MAX_TARGET_URI_BYTES))));
		assertThatThrownBy(() -> customConnector.execute(hugeUriCall, STATIC_CREDENTIAL))
			.isInstanceOf(ApiLinkException.class)
			.satisfies(ex -> assertThat(((ApiLinkException) ex).errorCode())
				.isEqualTo(ApiLinkException.ErrorCode.INVALID_ARGUMENTS));
		assertThat(requestCount.get()).isEqualTo(countBefore);

		// 5. application/merge-patch+json serialized as JSON with declared Content-Type
		ToolCall patchCall = call("catalog__patchPost", Map.of("body", Map.of("title", "Updated")));
		ToolExecutionOutput patchOut = customConnector.execute(patchCall, STATIC_CREDENTIAL);
		assertThat(patchOut.statusCode()).isEqualTo(200);
		assertThat(lastContentType.get()).startsWith("application/merge-patch+json");
		assertThat(lastBody.get()).isEqualTo("{\"title\":\"Updated\"}");
	}

	@Test
	void rejectsQueryOrFragmentInBaseUrlAndWrapsMalformedUriAsInvalidArguments() throws Exception {
		String validBase = "http://127.0.0.1:" + server.getAddress().getPort();
		SharedHttpClientConfig.ServiceRestClients clients = SharedHttpClientConfig
			.buildServiceRestClients(oauthHttpClient, openApiHttpClient, buildProperties(validBase), true);
		OpenApiCatalogLoader loader = new OpenApiCatalogLoader(buildProperties(validBase), new DefaultResourceLoader());
		Map<String, OpenApiOperationSpec> catalog = loader.loadAll();

		// 1. Base URL with query or fragment fails closed with
		// ApiLinkException(INVALID_ARGUMENTS)
		for (String badBase : List.of(validBase + "?tenant=1", validBase + "#frag", "http://bad host")) {
			OpenApiConnector badConnector = new OpenApiConnector(buildProperties(badBase), catalog, clients,
					new BoundedStreamReader(), new ObjectMapper(), FIXED_CLOCK);
			ToolCall call = call("catalog__getCategory",
					Map.of("path", Map.of("categoryId", "cat-1"), "query", Map.of("includeArchived", false)));
			assertThatThrownBy(() -> badConnector.validateCallInputs(call)).isInstanceOf(ApiLinkException.class)
				.satisfies(ex -> assertThat(((ApiLinkException) ex).errorCode())
					.isEqualTo(ApiLinkException.ErrorCode.INVALID_ARGUMENTS));
		}

		// 2. Leading/trailing whitespace in base-url is trimmed cleanly
		OpenApiConnector paddedBaseConnector = new OpenApiConnector(buildProperties("  " + validBase + "  "), catalog,
				clients, new BoundedStreamReader(), new ObjectMapper(), FIXED_CLOCK);
		ToolCall validCall = call("catalog__getCategory",
				Map.of("path", Map.of("categoryId", "cat-1"), "query", Map.of("includeArchived", false)));
		assertThat(paddedBaseConnector.execute(validCall, STATIC_CREDENTIAL).statusCode()).isEqualTo(200);

		// 3. Unencoded whitespace in pathTemplate wraps URI.create failure as
		// ApiLinkException(INVALID_ARGUMENTS)
		OpenApiOperationSpec badPathOp = new OpenApiOperationSpec("catalog__badTemplate", "catalog", "Bad", "GET",
				"/bad path/{id}", io.github.agrosu.apilink.spi.ActionType.READ, List.of(), null, false, Map.of());
		OpenApiConnector badPathConnector = new OpenApiConnector(buildProperties(validBase),
				Map.of("catalog__badTemplate", badPathOp), clients, new BoundedStreamReader(), new ObjectMapper(),
				FIXED_CLOCK);
		assertThatThrownBy(() -> badPathConnector
			.validateCallInputs(call("catalog__badTemplate", Map.of("path", Map.of("id", "ok")))))
			.isInstanceOf(ApiLinkException.class)
			.satisfies(ex -> assertThat(((ApiLinkException) ex).errorCode())
				.isEqualTo(ApiLinkException.ErrorCode.INVALID_ARGUMENTS));
	}

	@Test
	void abortsOversizedUpstreamResponseBeyondOneMibCap() {
		ToolCall call = call("catalog__getCategory",
				Map.of("path", Map.of("categoryId", "oversized"), "query", Map.of("includeArchived", false)));

		assertThatThrownBy(() -> connector.execute(call, STATIC_CREDENTIAL))
			.isInstanceOf(ResponseTooLargeException.class);
	}

	private static ToolCall call(String toolName, Map<String, Object> arguments) {
		return new ToolCall(toolName, "catalog", arguments, TEST_CONTEXT);
	}

	private void recordRequest(com.sun.net.httpserver.HttpExchange exchange) throws IOException {
		requestCount.incrementAndGet();
		lastMethod.set(exchange.getRequestMethod());
		lastRawUri.set(exchange.getRequestURI().toASCIIString());
		lastContentType.set(exchange.getRequestHeaders().getFirst("Content-Type"));
		lastAuthHeader.set(exchange.getRequestHeaders().getFirst("X-Api-Key"));
		lastTenantHeader.set(exchange.getRequestHeaders().getFirst("X-Tenant-Hint"));
		lastAcceptHeaders.set(exchange.getRequestHeaders().get("Accept"));
		lastUserAgentHeaders.set(exchange.getRequestHeaders().get("User-Agent"));
		lastApiVersionHeader.set(exchange.getRequestHeaders().getFirst("X-Api-Version"));
		byte[] reqBytes = exchange.getRequestBody().readAllBytes();
		lastBody.set(new String(reqBytes, StandardCharsets.UTF_8));
	}

	private static void respond(com.sun.net.httpserver.HttpExchange exchange, int status, byte[] body)
			throws IOException {
		exchange.sendResponseHeaders(status, body.length);
		try (OutputStream os = exchange.getResponseBody()) {
			os.write(body);
		}
	}

	private static ApiLinkProperties buildProperties(String baseUrl) {
		ApiLinkProperties.AuthConfig auth = new ApiLinkProperties.AuthConfig(
				ApiLinkProperties.AuthConfig.TYPE_STATIC_HEADER, null, null, null, null, null, null, null, null, null,
				null, null, "X-Api-Key", "", "secret-static-token");
		ApiLinkProperties.ServiceConfig service = new ApiLinkProperties.ServiceConfig(FIXTURE_PATH, fixtureSha256,
				baseUrl, List.of("127.0.0.1"), 3000, 15000, auth,
				new ApiLinkProperties.ExposeConfig(
						List.of("getCategory", "GET /catalog/items", "searchCatalog", "submitForm"),
						List.of("searchCatalog"), List.of("catalog__submitForm")));
		return new ApiLinkProperties(1,
				new ApiLinkProperties.SecurityProperties(List.of("m".repeat(32)), List.of("a".repeat(32)), 65536,
						List.of()),
				new ApiLinkProperties.OAuthProperties(false, "", 300, 30, "v1", Map.of()),
				ApiLinkProperties.DefaultsProperties.standard(), Map.of("catalog", service));
	}

}
