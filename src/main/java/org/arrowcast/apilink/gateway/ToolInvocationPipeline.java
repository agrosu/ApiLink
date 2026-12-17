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
import org.springframework.beans.factory.annotation.Autowired;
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
 *     <li>{@code 204}/empty handling, error-body sanitization, and fail-closed
 *         {@code Project -> Truncate -> Redact -> Final Budget} response processing</li>
 *     <li>Post-call structured ECS audit logging &amp; bounded Micrometer metrics</li>
 * </ol>
 */
@Component
public class ToolInvocationPipeline {

    public static final Dialect SCHEMA_DIALECT = Dialect.builder(Dialects.getDraft202012())
            .keyword(new NonValidationKeyword("discriminator"))
            .build();

    private static final int MAX_ERROR_SUMMARY_CHARS = 256;
    private static final int MAX_ERROR_BODY_SAMPLE_BYTES = 16_384;
    private static final int MAX_ERROR_JSON_PARSE_BYTES = 65_536;
    private static final Pattern HTML_TAG_PATTERN = Pattern.compile("<[^>]+>");
    private static final Pattern CONTROL_OR_WHITESPACE = Pattern.compile("[\\p{Cntrl}\\s]+");

    private final ApiLinkProperties properties;
    private final OpenApiConnector openApiConnector;
    private final RateLimiter rateLimiter;
    private final CredentialProvider credentialProvider;
    private final ResponseProjector responseProjector;
    private final JsonTruncator jsonTruncator;
    private final PiiRedactor piiRedactor;
    private final AuditLogger auditLogger;
    private final ObjectMapper objectMapper;
    private final Map<String, Schema> compiledSchemas;

    @Autowired
    public ToolInvocationPipeline(
            ApiLinkProperties properties,
            OpenApiConnector openApiConnector,
            RateLimiter rateLimiter,
            CredentialProvider credentialProvider,
            ResponseProjector responseProjector,
            JsonTruncator jsonTruncator,
            PiiRedactor piiRedactor,
            AuditLogger auditLogger,
            ObjectMapper objectMapper
    ) {
        this.properties = Objects.requireNonNull(properties, "properties must not be null");
        this.openApiConnector = Objects.requireNonNull(openApiConnector, "openApiConnector must not be null");
        this.rateLimiter = Objects.requireNonNull(rateLimiter, "rateLimiter must not be null");
        this.credentialProvider = Objects.requireNonNull(credentialProvider, "credentialProvider must not be null");
        this.responseProjector = Objects.requireNonNull(responseProjector, "responseProjector must not be null");
        this.jsonTruncator = Objects.requireNonNull(jsonTruncator, "jsonTruncator must not be null");
        this.piiRedactor = Objects.requireNonNull(piiRedactor, "piiRedactor must not be null");
        this.auditLogger = Objects.requireNonNull(auditLogger, "auditLogger must not be null");
        this.objectMapper = Objects.requireNonNull(objectMapper, "objectMapper must not be null");

        SchemaRegistry schemaRegistry = SchemaRegistry.withDialect(SCHEMA_DIALECT);
        Map<String, Schema> schemas = new LinkedHashMap<>();
        for (String toolName : openApiConnector.activeToolNames()) {
            OpenApiOperationSpec op = openApiConnector.findOperation(toolName).orElseThrow();
            JsonNode schemaNode = objectMapper.valueToTree(op.inputJsonSchema());
            schemas.put(toolName, schemaRegistry.getSchema(schemaNode));
        }
        this.compiledSchemas = Collections.unmodifiableMap(schemas);
    }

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
        this(
                properties,
                openApiConnector,
                rateLimiter,
                credentialProvider,
                new ResponseProjector(properties),
                jsonTruncator,
                piiRedactor,
                auditLogger,
                objectMapper
        );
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
                    "Gateway rate limit exceeded for service '" + spec.serviceId() + "'",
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
                    upstreamReqId, status, elapsedMs(startNanos), upstreamMs, 0, false, 0, false, retryAfter);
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
                sanitizedSummary = buildSanitizedErrorSummary(spec.serviceId(), status, output.rawBodyBytes());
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

        // Project -> Truncate -> Redact -> Final Budget (fail-closed)
        ApiLinkProperties.ServiceConfig serviceConfig = properties.services().get(spec.serviceId());
        int maxReturnBytes = serviceConfig != null
                ? serviceConfig.effectiveMaxResponseReturnBytes(properties.defaults())
                : properties.defaults().maxResponseReturnBytes();
        ResponseProjector.ProjectionResult projectionResult;
        JsonTruncator.TruncationOutcome truncationOutcome;
        PiiRedactor.RedactionResult redactionResult;
        JsonTruncator.FinalBudgetResult finalBudget;
        try {
            projectionResult = responseProjector.project(spec.toolName(), parsed);
            truncationOutcome = jsonTruncator.truncate(projectionResult.node(), maxReturnBytes);
            redactionResult = piiRedactor.redact(
                    spec.serviceId(),
                    truncationOutcome.node(),
                    truncationOutcome.truncated() ? truncationOutcome.sourceField() : null);
            finalBudget = jsonTruncator.enforceFinalBudgetWithStatus(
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

        String finalJson = finalBudget.json();
        int finalBytes = finalJson.getBytes(StandardCharsets.UTF_8).length;
        auditLogger.logToolResult(ctx, spec.serviceId(), spec.toolName(), spec.pathTemplate(),
                spec.actionType(), spec.httpMethod(), "ALLOWED",
                upstreamReqId, status, elapsedMs(startNanos), upstreamMs,
                redactionResult.redactionCount(), finalBudget.truncated(), finalBytes,
                projectionResult.projected(), null);

        return new InvocationResult.Completed(finalJson, finalBudget.truncated(), redactionResult.redactionCount());
    }

    private String buildSanitizedErrorSummary(String serviceId, int status, byte[] rawBody) {
        String prefix = "Upstream returned HTTP " + status;
        if (rawBody == null || rawBody.length == 0) {
            return prefix;
        }
        if (looksLikeJson(rawBody)) {
            if (rawBody.length > MAX_ERROR_JSON_PARSE_BYTES) {
                return prefix;
            }
            JsonNode parsedError = null;
            try {
                parsedError = objectMapper.readTree(rawBody);
            } catch (RuntimeException ignored) {
                // Not valid JSON despite leading '{' or '[' — fall through to text/HTML sanitization
            }
            if (parsedError != null && !parsedError.isMissingNode()) {
                PiiRedactor.RedactionResult redactedJson = piiRedactor.redact(serviceId, parsedError);
                String compact = objectMapper.writeValueAsString(redactedJson.node());
                String cleaned = CONTROL_OR_WHITESPACE.matcher(compact).replaceAll(" ").trim();
                if (cleaned.isEmpty()) {
                    return prefix;
                }
                return truncateUtf16Safe(prefix + ": " + cleaned, MAX_ERROR_SUMMARY_CHARS);
            }
        }

        int sampleLen = utf8SafePrefixLength(rawBody, Math.min(rawBody.length, MAX_ERROR_BODY_SAMPLE_BYTES));
        boolean clipped = sampleLen < rawBody.length;
        String raw = new String(rawBody, 0, sampleLen, StandardCharsets.UTF_8);
        if (clipped) {
            raw = dropTrailingIncompleteFragment(raw);
            if (raw.isEmpty()) {
                return prefix;
            }
        }
        String stripped = HTML_TAG_PATTERN.matcher(raw).replaceAll(" ");
        stripped = CONTROL_OR_WHITESPACE.matcher(stripped).replaceAll(" ").trim();
        if (stripped.isEmpty()) {
            return prefix;
        }
        String redacted = piiRedactor.redactText(serviceId, stripped);
        return truncateUtf16Safe(prefix + ": " + redacted, MAX_ERROR_SUMMARY_CHARS);
    }

    private static boolean looksLikeJson(byte[] rawBody) {
        for (byte b : rawBody) {
            if (b == ' ' || b == '\t' || b == '\r' || b == '\n') {
                continue;
            }
            return b == '{' || b == '[';
        }
        return false;
    }

    private static int utf8SafePrefixLength(byte[] bytes, int maxLen) {
        if (maxLen <= 0 || maxLen >= bytes.length) {
            return Math.max(0, maxLen);
        }
        // Only trim if the byte immediately after maxLen is a UTF-8 continuation byte (10xxxxxx)
        if ((bytes[maxLen] & 0xC0) != 0x80) {
            return maxLen;
        }
        int len = maxLen;
        int stepped = 0;
        while (len > 0 && stepped < 3 && (bytes[len - 1] & 0xC0) == 0x80) {
            len--;
            stepped++;
        }
        if (len > 0 && (bytes[len - 1] & 0xC0) == 0xC0) {
            len--;
        }
        return len;
    }

    private static String dropTrailingIncompleteFragment(String sampled) {
        String trimmed = sampled;
        int lastOpenTag = trimmed.lastIndexOf('<');
        int lastCloseTag = trimmed.lastIndexOf('>');
        if (lastOpenTag > lastCloseTag) {
            return trimmed.substring(0, lastOpenTag);
        }
        int cut = trimmed.length() - 1;
        while (cut >= 0 && !Character.isWhitespace(trimmed.charAt(cut)) && trimmed.charAt(cut) != '>') {
            cut--;
        }
        if (cut < 0) {
            return "";
        }
        return trimmed.charAt(cut) == '>' ? trimmed.substring(0, cut + 1) : trimmed.substring(0, cut);
    }

    private static String truncateUtf16Safe(String value, int maxChars) {
        if (value.length() <= maxChars) {
            return value;
        }
        int end = Math.max(0, maxChars - 3);
        if (end > 0 && Character.isHighSurrogate(value.charAt(end - 1))) {
            end--;
        }
        return value.substring(0, end) + "...";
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
