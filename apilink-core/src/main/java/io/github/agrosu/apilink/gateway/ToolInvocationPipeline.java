package io.github.agrosu.apilink.gateway;

import java.util.Objects;
import java.util.Optional;

import com.networknt.schema.dialect.Dialect;
import com.networknt.schema.dialect.Dialects;
import com.networknt.schema.keyword.NonValidationKeyword;
import io.github.agrosu.apilink.config.ApiLinkProperties;
import io.github.agrosu.apilink.connector.openapi.OpenApiConnector;
import io.github.agrosu.apilink.connector.openapi.OpenApiOperationSpec;
import io.github.agrosu.apilink.spi.ActionType;
import io.github.agrosu.apilink.spi.ApiLinkException;
import io.github.agrosu.apilink.spi.CredentialProvider;
import io.github.agrosu.apilink.spi.ExecutionContext;
import io.github.agrosu.apilink.spi.OwnerServiceKey;
import io.github.agrosu.apilink.spi.RateLimiter;
import io.github.agrosu.apilink.spi.ToolCall;
import io.github.agrosu.apilink.spi.ToolExecutionOutput;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import tools.jackson.databind.ObjectMapper;

@Service
public class ToolInvocationPipeline {

	public static final Dialect SCHEMA_DIALECT = Dialect.builder(Dialects.getDraft202012())
		.keyword(new NonValidationKeyword("discriminator"))
		.build();

	private final CompiledToolSchemaValidator schemaValidator;

	private final RateLimiter rateLimiter;

	private final UpstreamToolExecutor upstreamExecutor;

	private final ToolResponseProcessor responseProcessor;

	private final AuditLogger auditLogger;

	@Autowired
	public ToolInvocationPipeline(CompiledToolSchemaValidator schemaValidator, RateLimiter rateLimiter,
			UpstreamToolExecutor upstreamExecutor, ToolResponseProcessor responseProcessor, AuditLogger auditLogger) {
		this.schemaValidator = Objects.requireNonNull(schemaValidator, "schemaValidator must not be null");
		this.rateLimiter = Objects.requireNonNull(rateLimiter, "rateLimiter must not be null");
		this.upstreamExecutor = Objects.requireNonNull(upstreamExecutor, "upstreamExecutor must not be null");
		this.responseProcessor = Objects.requireNonNull(responseProcessor, "responseProcessor must not be null");
		this.auditLogger = Objects.requireNonNull(auditLogger, "auditLogger must not be null");
	}

	public ToolInvocationPipeline(ApiLinkProperties properties, OpenApiConnector openApiConnector,
			RateLimiter rateLimiter, CredentialProvider credentialProvider, ResponseProjector responseProjector,
			JsonTruncator jsonTruncator, PiiRedactor piiRedactor, AuditLogger auditLogger, ObjectMapper objectMapper) {
		this(new CompiledToolSchemaValidator(openApiConnector, objectMapper), rateLimiter,
				new UpstreamToolExecutor(openApiConnector, credentialProvider),
				new ToolResponseProcessor(properties, responseProjector, jsonTruncator, piiRedactor, objectMapper),
				auditLogger);
	}

	public ToolInvocationPipeline(ApiLinkProperties properties, OpenApiConnector openApiConnector,
			RateLimiter rateLimiter, CredentialProvider credentialProvider, JsonTruncator jsonTruncator,
			PiiRedactor piiRedactor, AuditLogger auditLogger, ObjectMapper objectMapper) {
		this(properties, openApiConnector, rateLimiter, credentialProvider, new ResponseProjector(properties),
				jsonTruncator, piiRedactor, auditLogger, objectMapper);
	}

	public InvocationResult invoke(ToolCall call) {
		Objects.requireNonNull(call, "call must not be null");
		long startNanos = System.nanoTime();
		ExecutionContext ctx = call.context();

		Optional<OpenApiOperationSpec> specOpt = schemaValidator.findOperation(call.toolName());
		if (specOpt.isEmpty()) {
			return denyUnknownTool(call, startNanos);
		}
		OpenApiOperationSpec spec = specOpt.get();
		if (spec.actionType() != ActionType.READ && spec.actionType() != ActionType.WRITE) {
			return denyUnsupportedAction(ctx, spec, startNanos);
		}

		Optional<InvocationResult.Denied> validationFailure = schemaValidator.validate(call, spec);
		if (validationFailure.isPresent()) {
			return recordAndReturnDenial(ctx, spec, validationFailure.get(), startNanos);
		}

		OwnerServiceKey ownerServiceKey = new OwnerServiceKey(ctx.ownerId(), spec.serviceId());
		RateLimiter.RateLimitDecision limitDecision = rateLimiter.tryConsume(ownerServiceKey, spec.actionType());
		if (!limitDecision.allowed()) {
			return denyRateLimited(ctx, spec, limitDecision.retryAfterSeconds(), startNanos);
		}

		if (spec.actionType() == ActionType.WRITE) {
			auditLogger.logToolAttempt(ctx, spec.serviceId(), spec.toolName(), spec.pathTemplate(), spec.actionType());
		}

		return executeAndProcessResponse(call, spec, ownerServiceKey, startNanos);
	}

	private InvocationResult executeAndProcessResponse(ToolCall call, OpenApiOperationSpec spec,
			OwnerServiceKey ownerServiceKey, long startNanos) {
		ExecutionContext ctx = call.context();
		return switch (upstreamExecutor.execute(call, spec, ownerServiceKey)) {
			case UpstreamToolExecutor.UpstreamOutcome.CallDenied denied ->
				recordAndReturnDenial(ctx, spec, denied.denied(), startNanos);
			case UpstreamToolExecutor.UpstreamOutcome.TransportFailed failed -> {
				logToolFailureResult(ctx, spec, failed.denied().code().name(), "", 0, startNanos, failed.upstreamMs());
				yield failed.denied();
			}
			case UpstreamToolExecutor.UpstreamOutcome.Succeeded succeeded ->
				handleUpstreamOutput(ctx, spec, succeeded.output(), startNanos, succeeded.upstreamMs());
		};
	}

	private InvocationResult handleUpstreamOutput(ExecutionContext ctx, OpenApiOperationSpec spec,
			ToolExecutionOutput output, long startNanos, long upstreamMs) {
		int status = output.statusCode();
		String upstreamReqId = output.upstreamRequestId() == null ? "" : output.upstreamRequestId();
		if (status < 200 || status >= 300) {
			return handleNon2xxResponse(ctx, spec, output, upstreamReqId, startNanos, upstreamMs);
		}
		return handle2xxResponse(ctx, spec, upstreamReqId, status, output.rawBodyBytes(), startNanos, upstreamMs);
	}

	private InvocationResult.Denied handleNon2xxResponse(ExecutionContext ctx, OpenApiOperationSpec spec,
			ToolExecutionOutput output, String upstreamReqId, long startNanos, long upstreamMs) {
		int status = output.statusCode();
		if (status == 429) {
			long retryAfter = output.retryAfterSeconds().orElse(60L);
			auditLogger.logToolResult(
					new AuditLogger.ToolResultEvent(ctx, spec.serviceId(), spec.toolName(), spec.pathTemplate(),
							spec.actionType(), spec.httpMethod(), ApiLinkException.ErrorCode.RATE_LIMITED.name(),
							upstreamReqId, status, elapsedMs(startNanos), upstreamMs, 0, false, 0, false, retryAfter));
			return new InvocationResult.Denied(ApiLinkException.ErrorCode.RATE_LIMITED,
					"Upstream service returned 429 Too Many Requests", true, retryAfter);
		}

		try {
			String summary = responseProcessor.buildSanitizedErrorSummary(spec.serviceId(), status,
					output.rawBodyBytes());
			logToolFailureResult(ctx, spec, ApiLinkException.ErrorCode.UPSTREAM_ERROR.name(), upstreamReqId, status,
					startNanos, upstreamMs);
			return new InvocationResult.Denied(ApiLinkException.ErrorCode.UPSTREAM_ERROR, summary, status >= 500, null);
		}
		catch (ApiLinkException ex) {
			logToolFailureResult(ctx, spec, ex.errorCode().name(), upstreamReqId, status, startNanos, upstreamMs);
			return InvocationResult.Denied.fromException(ex);
		}
	}

	private InvocationResult handle2xxResponse(ExecutionContext ctx, OpenApiOperationSpec spec, String upstreamReqId,
			int status, byte[] rawBody, long startNanos, long upstreamMs) {
		return switch (responseProcessor.process2xx(spec.serviceId(), spec.toolName(), status, rawBody)) {
			case ToolResponseProcessor.Processed2xxOutcome.Completed completed -> {
				auditLogger.logToolResult(new AuditLogger.ToolResultEvent(ctx, spec.serviceId(), spec.toolName(),
						spec.pathTemplate(), spec.actionType(), spec.httpMethod(), "ALLOWED", upstreamReqId, status,
						elapsedMs(startNanos), upstreamMs, completed.redactionCount(), completed.truncated(),
						completed.responseBytes(), completed.projected(), null));
				yield new InvocationResult.Completed(completed.jsonBody(), completed.truncated(),
						completed.redactionCount());
			}
			case ToolResponseProcessor.Processed2xxOutcome.Denied denied -> {
				logToolFailureResult(ctx, spec, denied.denied().code().name(), upstreamReqId, status, startNanos,
						upstreamMs);
				yield denied.denied();
			}
		};
	}

	private InvocationResult.Denied denyUnknownTool(ToolCall call, long startNanos) {
		auditLogger.logToolDenied(new AuditLogger.ToolDeniedEvent(call.context(), call.serviceId(), call.toolName(), "",
				"", ApiLinkException.ErrorCode.INVALID_ARGUMENTS.name(), elapsedMs(startNanos), false));
		return new InvocationResult.Denied(ApiLinkException.ErrorCode.INVALID_ARGUMENTS,
				"Tool is unknown or disabled: " + call.toolName(), false, null);
	}

	private InvocationResult.Denied denyUnsupportedAction(ExecutionContext ctx, OpenApiOperationSpec spec,
			long startNanos) {
		InvocationResult.Denied denied = new InvocationResult.Denied(ApiLinkException.ErrorCode.INVALID_ARGUMENTS,
				"Tool action type is not permitted: " + spec.actionType(), false, null);
		return recordAndReturnDenial(ctx, spec, denied, startNanos);
	}

	private InvocationResult.Denied denyRateLimited(ExecutionContext ctx, OpenApiOperationSpec spec,
			long retryAfterSeconds, long startNanos) {
		InvocationResult.Denied denied = new InvocationResult.Denied(ApiLinkException.ErrorCode.RATE_LIMITED,
				"Gateway rate limit exceeded for service '" + spec.serviceId() + "'", true, retryAfterSeconds);
		return recordAndReturnDenial(ctx, spec, denied, startNanos);
	}

	private InvocationResult.Denied recordAndReturnDenial(ExecutionContext ctx, OpenApiOperationSpec spec,
			InvocationResult.Denied denied, long startNanos) {
		auditLogger.logToolDenied(new AuditLogger.ToolDeniedEvent(ctx, spec.serviceId(), spec.toolName(),
				spec.pathTemplate(), spec.httpMethod(), denied.code().name(), elapsedMs(startNanos), true));
		return denied;
	}

	private void logToolFailureResult(ExecutionContext ctx, OpenApiOperationSpec spec, String decision,
			String upstreamReqId, int status, long startNanos, long upstreamMs) {
		auditLogger.logToolResult(new AuditLogger.ToolResultEvent(ctx, spec.serviceId(), spec.toolName(),
				spec.pathTemplate(), spec.actionType(), spec.httpMethod(), decision, upstreamReqId, status,
				elapsedMs(startNanos), upstreamMs, 0, false, 0, false, null));
	}

	private static long elapsedMs(long startNanos) {
		return Math.max(0L, (System.nanoTime() - startNanos) / 1_000_000L);
	}

}
