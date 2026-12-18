package io.github.agrosu.apilink.gateway;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalLong;
import java.util.Set;

import io.github.agrosu.apilink.config.ApiLinkProperties;
import io.github.agrosu.apilink.connector.openapi.OpenApiConnector;
import io.github.agrosu.apilink.connector.openapi.OpenApiOperationSpec;
import io.github.agrosu.apilink.http.ResponseTooLargeException;
import io.github.agrosu.apilink.http.SsrfBlockedException;
import io.github.agrosu.apilink.spi.ActionType;
import io.github.agrosu.apilink.spi.ApiLinkException;
import io.github.agrosu.apilink.spi.CredentialProvider;
import io.github.agrosu.apilink.spi.ExecutionContext;
import io.github.agrosu.apilink.spi.OwnerServiceKey;
import io.github.agrosu.apilink.spi.RateLimiter;
import io.github.agrosu.apilink.spi.ToolCall;
import io.github.agrosu.apilink.spi.ToolExecutionOutput;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.web.client.ResourceAccessException;
import tools.jackson.databind.ObjectMapper;

class ToolInvocationPipelineTest {

	private static final ExecutionContext CTX = new ExecutionContext("default", "MCP_CLIENT", "runtime-token", "corr-1",
			"mcp-1", "req-1");

	private static final OpenApiOperationSpec READ_SPEC = new OpenApiOperationSpec("shop__listOrders", "shop",
			"List orders", "GET", "/orders", ActionType.READ, List.of(), null, false,
			Map.of("type", "object", "additionalProperties", false, "properties", Map.of("a", Map.of("type", "string"),
					"b", Map.of("type", "string"), "c", Map.of("type", "string"), "d", Map.of("type", "string")),
					"required", List.of("a", "b", "c", "d")));

	private static final OpenApiOperationSpec WRITE_SPEC = new OpenApiOperationSpec("shop__createOrder", "shop",
			"Create order", "POST", "/orders", ActionType.WRITE, List.of(), "application/json", false,
			Map.of("type", "object", "additionalProperties", false, "properties", Map.of()));

	private static final OpenApiOperationSpec DESTRUCTIVE_SPEC = new OpenApiOperationSpec("shop__deleteOrder", "shop",
			"Delete order", "DELETE", "/orders/{id}", ActionType.DESTRUCTIVE, List.of(), null, false,
			Map.of("type", "object", "properties", Map.of()));

	private ApiLinkProperties properties;

	private OpenApiConnector connector;

	private RateLimiter rateLimiter;

	private CredentialProvider credentialProvider;

	private ResponseProjector responseProjector;

	private JsonTruncator jsonTruncator;

	private PiiRedactor piiRedactor;

	private SimpleMeterRegistry meterRegistry;

	private AuditLogger auditLogger;

	private ObjectMapper objectMapper;

	@BeforeEach
	void setUp() {
		properties = new ApiLinkProperties(1,
				new ApiLinkProperties.SecurityProperties(List.of("m".repeat(32)), List.of("a".repeat(32)), 65536,
						List.of()),
				new ApiLinkProperties.OAuthProperties(false, "", 300, 30, "v1", Map.of()),
				ApiLinkProperties.DefaultsProperties.standard(), Map.of());
		connector = mock(OpenApiConnector.class);
		rateLimiter = mock(RateLimiter.class);
		credentialProvider = mock(CredentialProvider.class);
		responseProjector = mock(ResponseProjector.class);
		objectMapper = new ObjectMapper();
		jsonTruncator = new JsonTruncator(objectMapper);
		piiRedactor = new PiiRedactor(properties);
		meterRegistry = new SimpleMeterRegistry();
		auditLogger = new AuditLogger(meterRegistry);

		when(connector.activeToolNames()).thenReturn(Set.of("shop__listOrders", "shop__createOrder"));
		when(connector.findOperation("shop__listOrders")).thenReturn(Optional.of(READ_SPEC));
		when(connector.findOperation("shop__createOrder")).thenReturn(Optional.of(WRITE_SPEC));
		when(connector.findOperation("shop__deleteOrder")).thenReturn(Optional.of(DESTRUCTIVE_SPEC));
		when(rateLimiter.tryConsume(any(), any())).thenReturn(RateLimiter.RateLimitDecision.allow());
		when(credentialProvider.resolve(any())).thenReturn(
				new CredentialProvider.ResolvedCredential("Authorization", "Bearer tok-1", OptionalLong.of(1L)));
		when(responseProjector.project(any(), any()))
			.thenAnswer(inv -> new ResponseProjector.ProjectionResult(inv.getArgument(1), false));
	}

	private ToolInvocationPipeline pipeline() {
		return new ToolInvocationPipeline(properties, connector, rateLimiter, credentialProvider, responseProjector,
				jsonTruncator, piiRedactor, auditLogger, objectMapper);
	}

	@Test
	void deniesUnknownToolWithInvalidArgumentsAndUnknownMetricTag() {
		ToolInvocationPipeline pipeline = pipeline();
		when(connector.findOperation("shop__missing")).thenReturn(Optional.empty());

		InvocationResult result = pipeline.invoke(new ToolCall("shop__missing", "shop", Map.of(), CTX));

		assertThat(result).isInstanceOf(InvocationResult.Denied.class);
		InvocationResult.Denied denied = (InvocationResult.Denied) result;
		assertThat(denied.code()).isEqualTo(ApiLinkException.ErrorCode.INVALID_ARGUMENTS);
		assertThat(meterRegistry.get(AuditLogger.METRIC_TOOL_CALLS)
			.tag("tool", "_unknown")
			.tag("outcome", "INVALID_ARGUMENTS")
			.counter()
			.count()).isEqualTo(1.0);
	}

	@Test
	void deniesDestructiveActionTypeFailClosed() {
		ToolInvocationPipeline pipeline = pipeline();

		InvocationResult result = pipeline.invoke(new ToolCall("shop__deleteOrder", "shop", Map.of(), CTX));

		assertThat(result).isInstanceOf(InvocationResult.Denied.class);
		InvocationResult.Denied denied = (InvocationResult.Denied) result;
		assertThat(denied.code()).isEqualTo(ApiLinkException.ErrorCode.INVALID_ARGUMENTS);
		assertThat(denied.message()).contains("DESTRUCTIVE");
		verify(rateLimiter, never()).tryConsume(any(), any());
	}

	@Test
	void validatesJsonSchemaAndCapsValidationErrorSummary() {
		ToolInvocationPipeline pipeline = pipeline();

		InvocationResult result = pipeline.invoke(new ToolCall("shop__listOrders", "shop", Map.of(), CTX));

		assertThat(result).isInstanceOf(InvocationResult.Denied.class);
		InvocationResult.Denied denied = (InvocationResult.Denied) result;
		assertThat(denied.code()).isEqualTo(ApiLinkException.ErrorCode.INVALID_ARGUMENTS);
		assertThat(denied.message()).contains("Invalid tool arguments:");
		assertThat(denied.message().length()).isLessThanOrEqualTo(256 + "Invalid tool arguments: ".length());
		verify(rateLimiter, never()).tryConsume(any(), any());
	}

	@Test
	void deniesWhenConnectorValidateCallInputsThrowsApiLinkException() {
		ToolInvocationPipeline pipeline = pipeline();
		doThrow(ApiLinkException.invalidArguments("Disallowed path traversal")).when(connector)
			.validateCallInputs(any());

		InvocationResult result = pipeline
			.invoke(new ToolCall("shop__listOrders", "shop", Map.of("a", "1", "b", "2", "c", "3", "d", "4"), CTX));

		assertThat(result).isInstanceOf(InvocationResult.Denied.class);
		assertThat(((InvocationResult.Denied) result).message()).contains("Disallowed path traversal");
		verify(rateLimiter, never()).tryConsume(any(), any());
	}

	@Test
	void deniesWhenRateLimiterRejectsCall() {
		ToolInvocationPipeline pipeline = pipeline();
		when(rateLimiter.tryConsume(any(), eq(ActionType.WRITE))).thenReturn(RateLimiter.RateLimitDecision.deny(12L));

		InvocationResult result = pipeline.invoke(new ToolCall("shop__createOrder", "shop", Map.of(), CTX));

		assertThat(result).isInstanceOf(InvocationResult.Denied.class);
		InvocationResult.Denied denied = (InvocationResult.Denied) result;
		assertThat(denied.code()).isEqualTo(ApiLinkException.ErrorCode.RATE_LIMITED);
		assertThat(denied.retryAfterSeconds()).isEqualTo(12L);
		verify(credentialProvider, never()).resolve(any());
	}

	@Test
	void deniesWhenCredentialResolutionThrowsApiLinkExceptionOrRuntimeException() {
		ToolInvocationPipeline pipeline = pipeline();
		doThrow(ApiLinkException.reauthRequired("reauth needed")).when(credentialProvider).resolve(any());

		InvocationResult.Denied first = (InvocationResult.Denied) pipeline
			.invoke(new ToolCall("shop__createOrder", "shop", Map.of(), CTX));
		assertThat(first.code()).isEqualTo(ApiLinkException.ErrorCode.REAUTH_REQUIRED);

		doThrow(new IllegalStateException("vault down")).when(credentialProvider).resolve(any());
		InvocationResult.Denied second = (InvocationResult.Denied) pipeline
			.invoke(new ToolCall("shop__createOrder", "shop", Map.of(), CTX));
		assertThat(second.code()).isEqualTo(ApiLinkException.ErrorCode.UPSTREAM_ERROR);
		assertThat(second.retryable()).isTrue();
	}

	@Test
	void retriesOnceOn401ForReadWithTokenVersionOnly() {
		ToolInvocationPipeline pipeline = pipeline();
		ToolCall readCall = new ToolCall("shop__listOrders", "shop", Map.of("a", "1", "b", "2", "c", "3", "d", "4"),
				CTX);
		CredentialProvider.ResolvedCredential refreshed = new CredentialProvider.ResolvedCredential("Authorization",
				"Bearer tok-2", OptionalLong.of(2L));
		when(credentialProvider.forceRefreshIfVersionMatches(new OwnerServiceKey("default", "shop"), 1L))
			.thenReturn(refreshed);
		when(connector.execute(eq(readCall), any()))
			.thenReturn(new ToolExecutionOutput(401, new byte[0], "application/json", "req-1", OptionalLong.empty()))
			.thenReturn(new ToolExecutionOutput(200, "{\"ok\":true}".getBytes(StandardCharsets.UTF_8),
					"application/json", "req-2", OptionalLong.empty()));

		InvocationResult result = pipeline.invoke(readCall);
		assertThat(result).isInstanceOf(InvocationResult.Completed.class);
		verify(credentialProvider).forceRefreshIfVersionMatches(new OwnerServiceKey("default", "shop"), 1L);
		verify(connector, times(2)).execute(eq(readCall), any());
	}

	@Test
	void doesNotRetryOn401ForWriteOrStaticHeaderCredential() {
		ToolInvocationPipeline pipeline = pipeline();
		ToolCall writeCall = new ToolCall("shop__createOrder", "shop", Map.of(), CTX);
		when(connector.execute(eq(writeCall), any())).thenReturn(new ToolExecutionOutput(401,
				"{\"error\":\"unauthorized\"}".getBytes(StandardCharsets.UTF_8), "application/json", "r1", null));

		InvocationResult.Denied writeResult = (InvocationResult.Denied) pipeline.invoke(writeCall);
		assertThat(writeResult.code()).isEqualTo(ApiLinkException.ErrorCode.UPSTREAM_ERROR);
		verify(credentialProvider, never()).forceRefreshIfVersionMatches(any(), any(Long.class));

		when(credentialProvider.resolve(any()))
			.thenReturn(new CredentialProvider.ResolvedCredential("X-Api-Key", "static-secret", OptionalLong.empty()));
		ToolCall readCall = new ToolCall("shop__listOrders", "shop", Map.of("a", "1", "b", "2", "c", "3", "d", "4"),
				CTX);
		when(connector.execute(eq(readCall), any()))
			.thenReturn(new ToolExecutionOutput(401, new byte[0], "application/json", "r2", null));

		InvocationResult.Denied staticResult = (InvocationResult.Denied) pipeline.invoke(readCall);
		assertThat(staticResult.code()).isEqualTo(ApiLinkException.ErrorCode.UPSTREAM_ERROR);
		verify(credentialProvider, never()).forceRefreshIfVersionMatches(any(), any(Long.class));
	}

	@Test
	void mapsAllUpstreamExecutionExceptionsFailClosed() {
		ToolInvocationPipeline pipeline = pipeline();
		ToolCall call = new ToolCall("shop__createOrder", "shop", Map.of(), CTX);

		doThrow(ApiLinkException.upstreamError("bad", false)).when(connector).execute(any(), any());
		assertThat(((InvocationResult.Denied) pipeline.invoke(call)).code())
			.isEqualTo(ApiLinkException.ErrorCode.UPSTREAM_ERROR);

		doThrow(new ResponseTooLargeException("too big", 1024)).when(connector).execute(any(), any());
		assertThat(((InvocationResult.Denied) pipeline.invoke(call)).code())
			.isEqualTo(ApiLinkException.ErrorCode.RESPONSE_TOO_LARGE);

		doThrow(new SsrfBlockedException("blocked")).when(connector).execute(any(), any());
		assertThat(((InvocationResult.Denied) pipeline.invoke(call)).message()).contains("network security policy");

		doThrow(new ResourceAccessException("io", new IOException(new SsrfBlockedException("nested")))).when(connector)
			.execute(any(), any());
		assertThat(((InvocationResult.Denied) pipeline.invoke(call)).message()).contains("network security policy");

		doThrow(new ResourceAccessException("io", new IOException(new ResponseTooLargeException("nested", 1024))))
			.when(connector)
			.execute(any(), any());
		assertThat(((InvocationResult.Denied) pipeline.invoke(call)).code())
			.isEqualTo(ApiLinkException.ErrorCode.RESPONSE_TOO_LARGE);

		doThrow(new ResourceAccessException("timeout")).when(connector).execute(any(), any());
		assertThat(((InvocationResult.Denied) pipeline.invoke(call)).retryable()).isTrue();

		doThrow(new IllegalStateException("boom")).when(connector).execute(any(), any());
		assertThat(((InvocationResult.Denied) pipeline.invoke(call)).message())
			.contains("Upstream invocation failed unexpectedly");
	}

	@Test
	void handles429AndNon2xxErrorBodyEdgeCases() {
		ToolInvocationPipeline pipeline = pipeline();
		ToolCall call = new ToolCall("shop__createOrder", "shop", Map.of(), CTX);

		when(connector.execute(any(), any()))
			.thenReturn(new ToolExecutionOutput(429, new byte[0], "text/plain", "r429", OptionalLong.empty()));
		InvocationResult.Denied rateLimited = (InvocationResult.Denied) pipeline.invoke(call);
		assertThat(rateLimited.code()).isEqualTo(ApiLinkException.ErrorCode.RATE_LIMITED);
		assertThat(rateLimited.retryAfterSeconds()).isEqualTo(60L);

		byte[] oversizedJsonError = ("{\"msg\":\"" + "x".repeat(70_000) + "\"}").getBytes(StandardCharsets.UTF_8);
		when(connector.execute(any(), any()))
			.thenReturn(new ToolExecutionOutput(500, oversizedJsonError, "application/json", "r500", null));
		InvocationResult.Denied oversized = (InvocationResult.Denied) pipeline.invoke(call);
		assertThat(oversized.message()).isEqualTo("Upstream returned HTTP 500");
		assertThat(oversized.retryable()).isTrue();

		when(connector.execute(any(), any())).thenReturn(new ToolExecutionOutput(502,
				"   <html>  </html>  ".getBytes(StandardCharsets.UTF_8), "text/html", "r502", null));
		assertThat(((InvocationResult.Denied) pipeline.invoke(call)).message()).isEqualTo("Upstream returned HTTP 502");

		when(connector.execute(any(), any())).thenReturn(new ToolExecutionOutput(503,
				("{not json " + "word ".repeat(4000)).getBytes(StandardCharsets.UTF_8), "text/plain", "r503", null));
		InvocationResult.Denied malformed = (InvocationResult.Denied) pipeline.invoke(call);
		assertThat(malformed.message()).startsWith("Upstream returned HTTP 503:");
		assertThat(malformed.message().length()).isLessThanOrEqualTo(256);
	}

	@Test
	void handlesMalformed2xxJsonAndFailClosedRedactionErrors() {
		ToolInvocationPipeline pipeline = pipeline();
		ToolCall call = new ToolCall("shop__createOrder", "shop", Map.of(), CTX);

		when(connector.execute(any(), any())).thenReturn(
				new ToolExecutionOutput(200, "not-json".getBytes(StandardCharsets.UTF_8), "text/plain", "r200", null));
		assertThat(((InvocationResult.Denied) pipeline.invoke(call)).message()).contains("non-JSON or malformed JSON");

		when(connector.execute(any(), any())).thenReturn(new ToolExecutionOutput(200,
				"{\"a\":1}".getBytes(StandardCharsets.UTF_8), "application/json", "r200b", null));
		doThrow(ApiLinkException.redactionFailed("depth exceeded", null)).when(responseProjector).project(any(), any());
		assertThat(((InvocationResult.Denied) pipeline.invoke(call)).code())
			.isEqualTo(ApiLinkException.ErrorCode.REDACTION_FAILED);

		doThrow(new IllegalStateException("unexpected")).when(responseProjector).project(any(), any());
		InvocationResult.Denied unexpected = (InvocationResult.Denied) pipeline.invoke(call);
		assertThat(unexpected.code()).isEqualTo(ApiLinkException.ErrorCode.REDACTION_FAILED);
		assertThat(unexpected.message()).contains("failed closed");
	}

	@Test
	void eightArgConstructorInitializesDefaultResponseProjectorAndCompletes200() {
		ToolInvocationPipeline pipeline = new ToolInvocationPipeline(properties, connector, rateLimiter,
				credentialProvider, jsonTruncator, piiRedactor, auditLogger, objectMapper);
		ToolCall call = new ToolCall("shop__createOrder", "shop", Map.of(), CTX);
		when(connector.execute(any(), any())).thenReturn(new ToolExecutionOutput(200,
				"{\"email\":\"a@b.com\"}".getBytes(StandardCharsets.UTF_8), "application/json", "r1", null));

		InvocationResult.Completed completed = (InvocationResult.Completed) pipeline.invoke(call);
		assertThat(completed.jsonBody()).contains("[REDACTED]");
		assertThat(completed.redactionCount()).isEqualTo(1);
	}

}
