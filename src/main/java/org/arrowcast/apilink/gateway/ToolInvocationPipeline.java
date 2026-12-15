package org.arrowcast.apilink.gateway;

import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.regex.Pattern;

import com.networknt.schema.Error;
import com.networknt.schema.Schema;
import com.networknt.schema.SchemaRegistry;
import com.networknt.schema.dialect.Dialect;
import com.networknt.schema.dialect.Dialects;
import com.networknt.schema.keyword.NonValidationKeyword;
import org.arrowcast.apilink.config.ApiLinkProperties;
import org.arrowcast.apilink.connector.openapi.OpenApiConnector;
import org.arrowcast.apilink.connector.openapi.OpenApiOperationSpec;
import org.arrowcast.apilink.http.ResponseTooLargeException;
import org.arrowcast.apilink.http.SsrfBlockedException;
import org.arrowcast.apilink.spi.ActionType;
import org.arrowcast.apilink.spi.ApiLinkException;
import org.arrowcast.apilink.spi.CredentialProvider;
import org.arrowcast.apilink.spi.ExecutionContext;
import org.arrowcast.apilink.spi.OwnerServiceKey;
import org.arrowcast.apilink.spi.RateLimiter;
import org.arrowcast.apilink.spi.ToolCall;
import org.arrowcast.apilink.spi.ToolExecutionOutput;
import org.springframework.stereotype.Component;
import org.springframework.web.client.ResourceAccessException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

/**
 * Coordinates the 7-step fail-closed ApiLink runtime execution pipeline:
 * <ol>
 *     <li>Tool lookup &amp; action policy enforcement</li>
 *     <li>JSON Schema argument validation ({@code com.networknt:json-schema-validator})</li>
 *     <li>Bucket4j per-service read / atomic multi-bandwidth write rate limiting</li>
 *     <li>Pre-call {@code TOOL_ATTEMPT} audit for {@code WRITE} tools</li>
 *     <li>Credential resolution, {@link OpenApiConnector} execution, and {@code READ}-only OAuth 401 retry-once</li>
 *     <li>{@code 204}/empty handling, error-body sanitization, structural truncate-before-redact (fail-closed)</li>
 *     <li>Post-call structured ECS audit logging &amp; bounded Micrometer metrics</li>
 * </ol>
 */
@Component
public class ToolInvocationPipeline {

    private static final int MAX_ERROR_SUMMARY_CHARS = 256;
    private static final Pattern HTML_TAG_PATTERN = Pattern.compile("<[^>]+>");
    private static final Pattern CONTROL_OR_WHITESPACE = Pattern.compile("[\\p{Cntrl}\\s]+");

    private final ApiLinkProperties properties;
    private final OpenApiConnector openApiConnector;
    private final RateLimiter rateLimiter;
    private final CredentialProvider credentialProvider;
    private final JsonTruncator jsonTruncator;
    private final PiiRedactor piiRedactor;
    private final AuditLogger auditLogger;
    private final ObjectMapper objectMapper;
    private final Map<String, Schema> compiledSchemas;

    public ToolInvocationPipeline(
            ApiLinkProperties properties,
            OpenApiConnector openApiConnector,
            RateLimiter rateLimiter,
            CredentialProvider credentialProvider,
            JsonTruncator jsonTruncator,
            PiiRedactor piiRedactor,
            AuditLogger auditLogger,
            ObjectMapper objectMapper
    ) {
        this.properties = Objects.requireNonNull(properties, "properties must not be null");
        this.openApiConnector = Objects.requireNonNull(openApiConnector, "openApiConnector must not be null");
        this.rateLimiter = Objects.requireNonNull(rateLimiter, "rateLimiter must not be null");
        this.credentialProvider = Objects.requireNonNull(credentialProvider, "credentialProvider must not be null");
        this.jsonTruncator = Objects.requireNonNull(jsonTruncator, "jsonTruncator must not be null");
        this.piiRedactor = Objects.requireNonNull(piiRedactor, "piiRedactor must not be null");
        this.auditLogger = Objects.requireNonNull(auditLogger, "auditLogger must not be null");
        this.objectMapper = Objects.requireNonNull(objectMapper, "objectMapper must not be null");

        Dialect dialect = Dialect.builder(Dialects.getDraft202012())
                .keyword(new NonValidationKeyword("discriminator"))
                .build();
        SchemaRegistry schemaRegistry = SchemaRegistry.withDialect(dialect);
        Map<String, Schema> schemas = new LinkedHashMap<>();
        for (String toolName : openApiConnector.activeToolNames()) {
            OpenApiOperationSpec op = openApiConnector.findOperation(toolName).orElseThrow();
            JsonNode schemaNode = objectMapper.valueToTree(op.inputJsonSchema());
            schemas.put(toolName, schemaRegistry.getSchema(schemaNode));
        }
        this.compiledSchemas = Collections.unmodifiableMap(schemas);
    }

    public InvocationResult invoke(ToolCall call) {
        Objects.requireNonNull(call, "call must not be null");
        long startNanos = System.nanoTime();
        ExecutionContext ctx = call.context();

        // Step 1: Tool resolution & action policy
        Optional<OpenApiOperationSpec> specOpt = openApiConnector.findOperation(call.toolName());
        if (specOpt.isEmpty()) {
            auditLogger.logToolDenied(ctx, call.serviceId(), call.toolName(), "", "",
                    ApiLinkException.ErrorCode.INVALID_ARGUMENTS.name(), elapsedMs(startNanos), false);
            return new InvocationResult.Denied(
                    ApiLinkException.ErrorCode.INVALID_ARGUMENTS,
                    "Tool is unknown or disabled: " + call.toolName(),
                    false,
                    null
            );
        }

        OpenApiOperationSpec spec = specOpt.get();
        if (spec.actionType() != ActionType.READ && spec.actionType() != ActionType.WRITE) {
            auditLogger.logToolDenied(ctx, spec.serviceId(), spec.toolName(), spec.pathTemplate(), spec.httpMethod(),
                    ApiLinkException.ErrorCode.INVALID_ARGUMENTS.name(), elapsedMs(startNanos), true);
            return new InvocationResult.Denied(
                    ApiLinkException.ErrorCode.INVALID_ARGUMENTS,
                    "Tool action type is not permitted: " + spec.actionType(),
                    false,
                    null
            );
        }

        // Step 2: JSON Schema argument validation + path/query/header injection checks
        Schema schema = compiledSchemas.get(spec.toolName());
        if (schema != null) {
            JsonNode argsNode = objectMapper.valueToTree(call.arguments());
            List<Error> validationErrors = schema.validate(argsNode);
            if (!validationErrors.isEmpty()) {
                String summary = formatValidationErrors(validationErrors);
                auditLogger.logToolDenied(ctx, spec.serviceId(), spec.toolName(), spec.pathTemplate(), spec.httpMethod(),
                        ApiLinkException.ErrorCode.INVALID_ARGUMENTS.name(), elapsedMs(startNanos), true);
                return new InvocationResult.Denied(
                        ApiLinkException.ErrorCode.INVALID_ARGUMENTS,
                        "Invalid tool arguments: " + summary,
                        false,
                        null
                );
            }
        }
        try {
            openApiConnector.validateCallInputs(call);
        } catch (ApiLinkException ex) {
            auditLogger.logToolDenied(ctx, spec.serviceId(), spec.toolName(), spec.pathTemplate(), spec.httpMethod(),
                    ex.errorCode().name(), elapsedMs(startNanos), true);
            return InvocationResult.Denied.fromException(ex);
        }

        // Step 3: Rate limit & write budget
        OwnerServiceKey ownerServiceKey = new OwnerServiceKey(ctx.ownerId(), spec.serviceId());
        RateLimiter.RateLimitDecision limitDecision = rateLimiter.tryConsume(ownerServiceKey, spec.actionType());
        if (!limitDecision.allowed()) {
            auditLogger.logToolDenied(ctx, spec.serviceId(), spec.toolName(), spec.pathTemplate(), spec.httpMethod(),
                    ApiLinkException.ErrorCode.RATE_LIMITED.name(), elapsedMs(startNanos), true);
            return new InvocationResult.Denied(
                    ApiLinkException.ErrorCode.RATE_LIMITED,
                    "Rate limit exceeded for service '" + spec.serviceId() + "'",
                    true,
                    limitDecision.retryAfterSeconds()
            );
        }

        // Step 4: Pre-call write audit
        if (spec.actionType() == ActionType.WRITE) {
            auditLogger.logToolAttempt(ctx, spec.serviceId(), spec.toolName(), spec.pathTemplate(), spec.actionType());
        }

        // Step 5: Credential resolution & upstream HTTP call (+ READ-only 401 retry-once)
        CredentialProvider.ResolvedCredential credential;
        try {
            credential = credentialProvider.resolve(ownerServiceKey);
        } catch (ApiLinkException ex) {
            auditLogger.logToolDenied(ctx, spec.serviceId(), spec.toolName(), spec.pathTemplate(), spec.httpMethod(),
                    ex.errorCode().name(), elapsedMs(startNanos), true);
            return InvocationResult.Denied.fromException(ex);
        } catch (RuntimeException ex) {
            auditLogger.logToolDenied(ctx, spec.serviceId(), spec.toolName(), spec.pathTemplate(), spec.httpMethod(),
                    ApiLinkException.ErrorCode.UPSTREAM_ERROR.name(), elapsedMs(startNanos), true);
            return new InvocationResult.Denied(
                    ApiLinkException.ErrorCode.UPSTREAM_ERROR,
                    "Failed to resolve upstream credentials",
                    true,
                    null
            );
        }

        long upstreamStartNanos = System.nanoTime();
        ToolExecutionOutput output;
        try {
            output = openApiConnector.execute(call, credential);
            if (output.statusCode() == 401
                    && spec.actionType() == ActionType.READ
                    && credential.tokenVersion().isPresent()) {
                CredentialProvider.ResolvedCredential refreshed = credentialProvider.forceRefreshIfVersionMatches(
                        ownerServiceKey, credential.tokenVersion().getAsLong());
                output = openApiConnector.execute(call, refreshed);
            }
        } catch (ApiLinkException ex) {
            auditLogger.logToolDenied(ctx, spec.serviceId(), spec.toolName(), spec.pathTemplate(), spec.httpMethod(),
                    ex.errorCode().name(), elapsedMs(startNanos), true);
            return InvocationResult.Denied.fromException(ex);
        } catch (ResponseTooLargeException ex) {
            long upstreamMs = elapsedMs(upstreamStartNanos);
            auditLogger.logToolResult(ctx, spec.serviceId(), spec.toolName(), spec.pathTemplate(),
                    spec.actionType(), spec.httpMethod(), ApiLinkException.ErrorCode.RESPONSE_TOO_LARGE.name(),
                    "", 0, elapsedMs(startNanos), upstreamMs, 0, false, 0);
            return new InvocationResult.Denied(
                    ApiLinkException.ErrorCode.RESPONSE_TOO_LARGE,
                    "Upstream response exceeded maximum read size limit",
                    false,
                    null
            );
        } catch (SsrfBlockedException ex) {
            auditLogger.logToolDenied(ctx, spec.serviceId(), spec.toolName(), spec.pathTemplate(), spec.httpMethod(),
                    ApiLinkException.ErrorCode.UPSTREAM_ERROR.name(), elapsedMs(startNanos), true);
            return new InvocationResult.Denied(
                    ApiLinkException.ErrorCode.UPSTREAM_ERROR,
                    "Outbound request blocked by network security policy",
                    false,
                    null
            );
        } catch (ResourceAccessException ex) {
            long upstreamMs = elapsedMs(upstreamStartNanos);
            if (containsCause(ex, SsrfBlockedException.class)) {
                auditLogger.logToolDenied(ctx, spec.serviceId(), spec.toolName(), spec.pathTemplate(), spec.httpMethod(),
                        ApiLinkException.ErrorCode.UPSTREAM_ERROR.name(), elapsedMs(startNanos), true);
                return new InvocationResult.Denied(
                        ApiLinkException.ErrorCode.UPSTREAM_ERROR,
                        "Outbound request blocked by network security policy",
                        false,
                        null
                );
            }
            if (containsCause(ex, ResponseTooLargeException.class)) {
                auditLogger.logToolResult(ctx, spec.serviceId(), spec.toolName(), spec.pathTemplate(),
                        spec.actionType(), spec.httpMethod(), ApiLinkException.ErrorCode.RESPONSE_TOO_LARGE.name(),
                        "", 0, elapsedMs(startNanos), upstreamMs, 0, false, 0);
                return new InvocationResult.Denied(
                        ApiLinkException.ErrorCode.RESPONSE_TOO_LARGE,
                        "Upstream response exceeded maximum read size limit",
                        false,
                        null
                );
            }
            auditLogger.logToolResult(ctx, spec.serviceId(), spec.toolName(), spec.pathTemplate(),
                    spec.actionType(), spec.httpMethod(), ApiLinkException.ErrorCode.UPSTREAM_ERROR.name(),
                    "", 0, elapsedMs(startNanos), upstreamMs, 0, false, 0);
            return new InvocationResult.Denied(
                    ApiLinkException.ErrorCode.UPSTREAM_ERROR,
                    "Upstream request failed due to network error or timeout",
                    true,
                    null
            );
        } catch (RuntimeException ex) {
            long upstreamMs = elapsedMs(upstreamStartNanos);
            auditLogger.logToolResult(ctx, spec.serviceId(), spec.toolName(), spec.pathTemplate(),
                    spec.actionType(), spec.httpMethod(), ApiLinkException.ErrorCode.UPSTREAM_ERROR.name(),
                    "", 0, elapsedMs(startNanos), upstreamMs, 0, false, 0);
            return new InvocationResult.Denied(
                    ApiLinkException.ErrorCode.UPSTREAM_ERROR,
                    "Upstream invocation failed unexpectedly",
                    true,
                    null
            );
        }

        long upstreamMs = elapsedMs(upstreamStartNanos);
        int status = output.statusCode();
        String upstreamReqId = output.upstreamRequestId() == null ? "" : output.upstreamRequestId();

        // Upstream 429 -> RATE_LIMITED without auto-retry
        if (status == 429) {
            long retryAfter = output.retryAfterSeconds().orElse(60L);
            auditLogger.logToolResult(ctx, spec.serviceId(), spec.toolName(), spec.pathTemplate(),
                    spec.actionType(), spec.httpMethod(), ApiLinkException.ErrorCode.RATE_LIMITED.name(),
                    upstreamReqId, status, elapsedMs(startNanos), upstreamMs, 0, false, 0);
            return new InvocationResult.Denied(
                    ApiLinkException.ErrorCode.RATE_LIMITED,
                    "Upstream service returned 429 Too Many Requests",
                    true,
                    retryAfter
            );
        }

        // Upstream non-2xx -> sanitized/redacted 256-char summary
        if (status < 200 || status >= 300) {
            String sanitizedSummary;
            try {
                sanitizedSummary = buildSanitizedErrorSummary(status, output.rawBodyBytes());
            } catch (ApiLinkException ex) {
                auditLogger.logToolResult(ctx, spec.serviceId(), spec.toolName(), spec.pathTemplate(),
                        spec.actionType(), spec.httpMethod(), ex.errorCode().name(),
                        upstreamReqId, status, elapsedMs(startNanos), upstreamMs, 0, false, 0);
                return InvocationResult.Denied.fromException(ex);
            }
            auditLogger.logToolResult(ctx, spec.serviceId(), spec.toolName(), spec.pathTemplate(),
                    spec.actionType(), spec.httpMethod(), ApiLinkException.ErrorCode.UPSTREAM_ERROR.name(),
                    upstreamReqId, status, elapsedMs(startNanos), upstreamMs, 0, false, 0);
            return new InvocationResult.Denied(
                    ApiLinkException.ErrorCode.UPSTREAM_ERROR,
                    sanitizedSummary,
                    status >= 500,
                    null
            );
        }

        // Step 6: 204 / empty 2xx handling
        byte[] rawBody = output.rawBodyBytes();
        if (status == 204 || isEffectivelyEmpty(rawBody)) {
            String emptyJson = "{\"status\":" + status + ",\"empty\":true}";
            int responseBytes = emptyJson.getBytes(StandardCharsets.UTF_8).length;
            auditLogger.logToolResult(ctx, spec.serviceId(), spec.toolName(), spec.pathTemplate(),
                    spec.actionType(), spec.httpMethod(), "ALLOWED",
                    upstreamReqId, status, elapsedMs(startNanos), upstreamMs, 0, false, responseBytes);
            return new InvocationResult.Completed(emptyJson, false, 0);
        }

        // Parse 2xx JSON via Jackson 3
        JsonNode parsed;
        try {
            parsed = objectMapper.readTree(rawBody);
        } catch (RuntimeException ex) {
            auditLogger.logToolResult(ctx, spec.serviceId(), spec.toolName(), spec.pathTemplate(),
                    spec.actionType(), spec.httpMethod(), ApiLinkException.ErrorCode.UPSTREAM_ERROR.name(),
                    upstreamReqId, status, elapsedMs(startNanos), upstreamMs, 0, false, 0);
            return new InvocationResult.Denied(
                    ApiLinkException.ErrorCode.UPSTREAM_ERROR,
                    "Upstream returned non-JSON or malformed JSON body",
                    false,
                    null
            );
        }
        if (parsed == null || parsed.isMissingNode()) {
            auditLogger.logToolResult(ctx, spec.serviceId(), spec.toolName(), spec.pathTemplate(),
                    spec.actionType(), spec.httpMethod(), ApiLinkException.ErrorCode.UPSTREAM_ERROR.name(),
                    upstreamReqId, status, elapsedMs(startNanos), upstreamMs, 0, false, 0);
            return new InvocationResult.Denied(
                    ApiLinkException.ErrorCode.UPSTREAM_ERROR,
                    "Upstream returned empty or unreadable JSON body",
                    false,
                    null
            );
        }

        // Truncate BEFORE PII redaction (fail-closed)
        int maxReturnBytes = properties.defaults().maxResponseReturnBytes();
        JsonTruncator.TruncationOutcome truncationOutcome;
        PiiRedactor.RedactionResult redactionResult;
        String finalJson;
        try {
            truncationOutcome = jsonTruncator.truncate(parsed, maxReturnBytes);
            redactionResult = piiRedactor.redact(truncationOutcome.node());
            finalJson = jsonTruncator.enforceFinalBudget(
                    redactionResult.node(), truncationOutcome.truncated(), maxReturnBytes);
        } catch (ApiLinkException ex) {
            auditLogger.logToolResult(ctx, spec.serviceId(), spec.toolName(), spec.pathTemplate(),
                    spec.actionType(), spec.httpMethod(), ex.errorCode().name(),
                    upstreamReqId, status, elapsedMs(startNanos), upstreamMs, 0, false, 0);
            return InvocationResult.Denied.fromException(ex);
        } catch (RuntimeException ex) {
            auditLogger.logToolResult(ctx, spec.serviceId(), spec.toolName(), spec.pathTemplate(),
                    spec.actionType(), spec.httpMethod(), ApiLinkException.ErrorCode.REDACTION_FAILED.name(),
                    upstreamReqId, status, elapsedMs(startNanos), upstreamMs, 0, false, 0);
            return new InvocationResult.Denied(
                    ApiLinkException.ErrorCode.REDACTION_FAILED,
                    "Response processing failed closed during redaction",
                    false,
                    null
            );
        }

        int finalBytes = finalJson.getBytes(StandardCharsets.UTF_8).length;
        auditLogger.logToolResult(ctx, spec.serviceId(), spec.toolName(), spec.pathTemplate(),
                spec.actionType(), spec.httpMethod(), "ALLOWED",
                upstreamReqId, status, elapsedMs(startNanos), upstreamMs,
                redactionResult.redactionCount(), truncationOutcome.truncated(), finalBytes);

        return new InvocationResult.Completed(finalJson, truncationOutcome.truncated(), redactionResult.redactionCount());
    }

    private String buildSanitizedErrorSummary(int status, byte[] rawBody) {
        String prefix = "Upstream returned HTTP " + status;
        if (rawBody == null || rawBody.length == 0) {
            return prefix;
        }
        int sampleLen = Math.min(rawBody.length, 1024);
        String raw = new String(rawBody, 0, sampleLen, StandardCharsets.UTF_8);
        String stripped = HTML_TAG_PATTERN.matcher(raw).replaceAll(" ");
        stripped = CONTROL_OR_WHITESPACE.matcher(stripped).replaceAll(" ").trim();
        if (stripped.isEmpty()) {
            return prefix;
        }
        String redacted = piiRedactor.redactText(stripped);
        String combined = prefix + ": " + redacted;
        if (combined.length() > MAX_ERROR_SUMMARY_CHARS) {
            return combined.substring(0, MAX_ERROR_SUMMARY_CHARS - 3) + "...";
        }
        return combined;
    }

    private static boolean isEffectivelyEmpty(byte[] bytes) {
        if (bytes == null || bytes.length == 0) {
            return true;
        }
        for (byte b : bytes) {
            if (!Character.isWhitespace(b)) {
                return false;
            }
        }
        return true;
    }

    private static String formatValidationErrors(List<Error> errors) {
        StringBuilder sb = new StringBuilder();
        int limit = Math.min(errors.size(), 3);
        for (int i = 0; i < limit; i++) {
            if (i > 0) {
                sb.append("; ");
            }
            sb.append(errors.get(i).getMessage());
        }
        String result = sb.toString();
        return result.length() > MAX_ERROR_SUMMARY_CHARS
                ? result.substring(0, MAX_ERROR_SUMMARY_CHARS - 3) + "..."
                : result;
    }

    private static boolean containsCause(Throwable ex, Class<? extends Throwable> target) {
        Throwable cursor = ex;
        while (cursor != null) {
            if (target.isInstance(cursor)) {
                return true;
            }
            cursor = cursor.getCause();
        }
        return false;
    }

    private static long elapsedMs(long startNanos) {
        return Math.max(0L, (System.nanoTime() - startNanos) / 1_000_000L);
    }
}
