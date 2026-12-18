package org.arrowcast.apilink.gateway;

import java.util.Objects;
import java.util.concurrent.TimeUnit;

import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.Timer;
import org.arrowcast.apilink.spi.ActionType;
import org.arrowcast.apilink.spi.ExecutionContext;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.slf4j.spi.LoggingEventBuilder;
import org.springframework.stereotype.Component;

/**
 * Emits single-line ECS-compatible structured audit events via SLF4J {@code addKeyValue}
 * and records bounded-cardinality Micrometer metrics. Never logs bearer tokens,
 * OAuth query parameters, cookies, or raw upstream payloads.
 */
@Component
public class AuditLogger {

    public static final String EVENT_TOOL_ATTEMPT = "TOOL_ATTEMPT";
    public static final String EVENT_TOOL_RESULT = "TOOL_RESULT";
    public static final String EVENT_TOOL_DENIED = "TOOL_DENIED";
    public static final String EVENT_OAUTH_LINK_STARTED = "OAUTH_LINK_STARTED";
    public static final String EVENT_OAUTH_LINK_COMPLETED = "OAUTH_LINK_COMPLETED";
    public static final String EVENT_OAUTH_LINK_FAILED = "OAUTH_LINK_FAILED";
    public static final String EVENT_OAUTH_REFRESH_FAILED = "OAUTH_REFRESH_FAILED";
    public static final String EVENT_OAUTH_REAUTH_REQUIRED = "OAUTH_REAUTH_REQUIRED";
    public static final String EVENT_OAUTH_BACKGROUND_REFRESH = "OAUTH_BACKGROUND_REFRESH";
    public static final String EVENT_OAUTH_KEYS_ROTATED = "OAUTH_KEYS_ROTATED";
    public static final String EVENT_OAUTH_UNLINKED = "OAUTH_UNLINKED";
    public static final String EVENT_AUTH_REJECTED = "AUTH_REJECTED";

    public static final String METRIC_TOOL_CALLS = "apilink.tool.calls";
    public static final String METRIC_TOOL_DURATION = "apilink.tool.duration";
    public static final String METRIC_UPSTREAM_DURATION = "apilink.upstream.duration";
    public static final String METRIC_PII_REDACTIONS = "apilink.pii.redactions";
    public static final String METRIC_OAUTH_REAUTH_REQUIRED = "apilink.oauth.reauth.required";
    public static final String METRIC_OAUTH_BACKGROUND_REFRESH = "apilink.oauth.background.refresh";
    public static final String METRIC_OAUTH_REFRESH_PERSIST_FAILURES = "apilink.oauth.refresh.persist.failures";
    public static final String METRIC_AUTH_REJECTED = "apilink.auth.rejected";

    private static final java.util.Set<String> KNOWN_AUTH_REJECTION_REASONS = java.util.Set.of(
            "INVALID_MCP_TOKEN",
            "MCP_ACCESS_DENIED",
            "INVALID_ADMIN_TOKEN",
            "ADMIN_ACCESS_DENIED",
            "ROUTE_DENIED",
            "DISALLOWED_MCP_ORIGIN",
            "DISALLOWED_CORS_METHOD",
            "DISALLOWED_CORS_HEADER",
            "CORS_PREFLIGHT_RATE_LIMITED",
            "MCP_PAYLOAD_TOO_LARGE"
    );

    private static final String UNKNOWN_TAG = "_unknown";
    private static final int MAX_SANITIZED_LENGTH = 128;

    private static final Logger log = LoggerFactory.getLogger(AuditLogger.class);

    private final MeterRegistry meterRegistry;

    public AuditLogger(MeterRegistry meterRegistry) {
        this.meterRegistry = Objects.requireNonNull(meterRegistry, "meterRegistry must not be null");
    }

    public void logToolAttempt(
            ExecutionContext context,
            String serviceId,
            String toolName,
            String pathTemplate,
            ActionType actionType
    ) {
        LoggingEventBuilder event = log.atInfo()
                .addKeyValue("event_type", EVENT_TOOL_ATTEMPT);
        addExecutionContext(event, context);
        event.addKeyValue("service_id", sanitize(serviceId))
                .addKeyValue("tool_name", sanitize(toolName))
                .addKeyValue("path_template", sanitize(pathTemplate))
                .addKeyValue("action_type", actionType == null ? ActionType.UNKNOWN.name() : actionType.name())
                .addKeyValue("decision", "ATTEMPT")
                .log("Tool execution attempt");
    }

    public void logToolResult(
            ExecutionContext context,
            String serviceId,
            String toolName,
            String pathTemplate,
            ActionType actionType,
            String httpMethod,
            String decision,
            String upstreamRequestId,
            int upstreamStatus,
            long latencyMsTotal,
            long latencyMsUpstream,
            int redactedFieldCount,
            boolean responseTruncated,
            int responseBytes
    ) {
        logToolResult(
                context, serviceId, toolName, pathTemplate, actionType, httpMethod, decision,
                upstreamRequestId, upstreamStatus, latencyMsTotal, latencyMsUpstream,
                redactedFieldCount, responseTruncated, responseBytes, false, null
        );
    }

    public void logToolResult(
            ExecutionContext context,
            String serviceId,
            String toolName,
            String pathTemplate,
            ActionType actionType,
            String httpMethod,
            String decision,
            String upstreamRequestId,
            int upstreamStatus,
            long latencyMsTotal,
            long latencyMsUpstream,
            int redactedFieldCount,
            boolean responseTruncated,
            int responseBytes,
            boolean responseProjected,
            Long retryAfterSeconds
    ) {
        String safeTool = sanitize(toolName);
        String safeMethod = sanitizeOrUnknown(httpMethod);
        String safeOutcome = sanitizeOrUnknown(decision);

        LoggingEventBuilder event = log.atInfo()
                .addKeyValue("event_type", EVENT_TOOL_RESULT);
        addExecutionContext(event, context);
        event.addKeyValue("service_id", sanitize(serviceId))
                .addKeyValue("tool_name", safeTool)
                .addKeyValue("path_template", sanitize(pathTemplate))
                .addKeyValue("action_type", actionType == null ? ActionType.UNKNOWN.name() : actionType.name())
                .addKeyValue("decision", safeOutcome)
                .addKeyValue("upstream_request_id", sanitize(upstreamRequestId))
                .addKeyValue("upstream_status", upstreamStatus)
                .addKeyValue("latency_ms_total", Math.max(0L, latencyMsTotal))
                .addKeyValue("latency_ms_upstream", Math.max(0L, latencyMsUpstream))
                .addKeyValue("redacted_field_count", Math.max(0, redactedFieldCount))
                .addKeyValue("response_projected", responseProjected)
                .addKeyValue("response_truncated", responseTruncated)
                .addKeyValue("response_bytes", Math.max(0, responseBytes));
        if (retryAfterSeconds != null) {
            event.addKeyValue("retry_after_seconds", Math.max(0L, retryAfterSeconds));
        }
        event.log("Tool execution completed");

        String metricTool = safeTool.isEmpty() ? UNKNOWN_TAG : safeTool;
        Counter.builder(METRIC_TOOL_CALLS)
                .tag("tool", metricTool)
                .tag("method", safeMethod)
                .tag("outcome", safeOutcome)
                .register(meterRegistry)
                .increment();
        Timer.builder(METRIC_TOOL_DURATION)
                .tag("tool", metricTool)
                .tag("method", safeMethod)
                .tag("outcome", safeOutcome)
                .register(meterRegistry)
                .record(Math.max(0L, latencyMsTotal), TimeUnit.MILLISECONDS);
        if (latencyMsUpstream >= 0L) {
            Timer.builder(METRIC_UPSTREAM_DURATION)
                    .tag("tool", metricTool)
                    .tag("method", safeMethod)
                    .tag("outcome", safeOutcome)
                    .register(meterRegistry)
                    .record(latencyMsUpstream, TimeUnit.MILLISECONDS);
        }
        if (redactedFieldCount > 0) {
            Counter.builder(METRIC_PII_REDACTIONS)
                    .tag("tool", metricTool)
                    .register(meterRegistry)
                    .increment(redactedFieldCount);
        }
    }

    public void logToolDenied(
            ExecutionContext context,
            String serviceId,
            String toolName,
            String pathTemplate,
            String httpMethod,
            String decision,
            long latencyMsTotal,
            boolean knownTool
    ) {
        String safeTool = sanitize(toolName);
        String safeMethod = sanitizeOrUnknown(httpMethod);
        String safeDecision = sanitizeOrUnknown(decision);

        LoggingEventBuilder event = log.atWarn()
                .addKeyValue("event_type", EVENT_TOOL_DENIED);
        addExecutionContext(event, context);
        event.addKeyValue("service_id", sanitize(serviceId))
                .addKeyValue("tool_name", safeTool)
                .addKeyValue("path_template", sanitize(pathTemplate))
                .addKeyValue("decision", safeDecision)
                .addKeyValue("latency_ms_total", Math.max(0L, latencyMsTotal))
                .log("Tool invocation denied");

        String metricTool = (knownTool && !safeTool.isEmpty()) ? safeTool : UNKNOWN_TAG;
        Counter.builder(METRIC_TOOL_CALLS)
                .tag("tool", metricTool)
                .tag("method", safeMethod)
                .tag("outcome", safeDecision)
                .register(meterRegistry)
                .increment();
        Timer.builder(METRIC_TOOL_DURATION)
                .tag("tool", metricTool)
                .tag("method", safeMethod)
                .tag("outcome", safeDecision)
                .register(meterRegistry)
                .record(Math.max(0L, latencyMsTotal), TimeUnit.MILLISECONDS);
    }

    public void logOAuthLinkStarted(String ownerId, String serviceId, String correlationId) {
        log.atInfo()
                .addKeyValue("event_type", EVENT_OAUTH_LINK_STARTED)
                .addKeyValue("owner_id", sanitize(ownerId))
                .addKeyValue("service_id", sanitize(serviceId))
                .addKeyValue("correlation_id", sanitize(correlationId))
                .addKeyValue("decision", "STARTED")
                .log("OAuth link flow started");
    }

    public void logOAuthLinkCompleted(String ownerId, String serviceId, String correlationId) {
        log.atInfo()
                .addKeyValue("event_type", EVENT_OAUTH_LINK_COMPLETED)
                .addKeyValue("owner_id", sanitize(ownerId))
                .addKeyValue("service_id", sanitize(serviceId))
                .addKeyValue("correlation_id", sanitize(correlationId))
                .addKeyValue("decision", "COMPLETED")
                .log("OAuth link flow completed");
    }

    public void logOAuthLinkFailed(String ownerId, String serviceId, String errorCode, String correlationId) {
        log.atWarn()
                .addKeyValue("event_type", EVENT_OAUTH_LINK_FAILED)
                .addKeyValue("owner_id", sanitize(ownerId))
                .addKeyValue("service_id", sanitize(serviceId))
                .addKeyValue("correlation_id", sanitize(correlationId))
                .addKeyValue("decision", sanitizeOrUnknown(errorCode))
                .log("OAuth link flow failed");
    }

    public void logOAuthRefreshFailed(
            String ownerId,
            String serviceId,
            String errorCode,
            boolean persistenceFailure
    ) {
        String safeService = sanitizeOrUnknown(serviceId);
        LoggingEventBuilder event = persistenceFailure ? log.atError() : log.atWarn();
        event.addKeyValue("event_type", EVENT_OAUTH_REFRESH_FAILED)
                .addKeyValue("owner_id", sanitize(ownerId))
                .addKeyValue("service_id", safeService)
                .addKeyValue("decision", sanitizeOrUnknown(errorCode))
                .addKeyValue("persistence_failure", persistenceFailure)
                .log(persistenceFailure
                        ? "OAuth token refresh succeeded upstream but failed to persist"
                        : "OAuth token refresh failed");

        if (persistenceFailure) {
            Counter.builder(METRIC_OAUTH_REFRESH_PERSIST_FAILURES)
                    .tag("service", safeService)
                    .register(meterRegistry)
                    .increment();
        }
    }

    public void logOAuthReauthRequired(String ownerId, String serviceId, String errorCode) {
        String safeService = sanitizeOrUnknown(serviceId);
        log.atWarn()
                .addKeyValue("event_type", EVENT_OAUTH_REAUTH_REQUIRED)
                .addKeyValue("owner_id", sanitize(ownerId))
                .addKeyValue("service_id", safeService)
                .addKeyValue("decision", sanitizeOrUnknown(errorCode))
                .log("OAuth service marked REAUTH_REQUIRED");

        Counter.builder(METRIC_OAUTH_REAUTH_REQUIRED)
                .tag("service", safeService)
                .register(meterRegistry)
                .increment();
    }

    public void logOAuthBackgroundRefresh(
            String ownerId,
            String serviceId,
            String outcome,
            String errorCode
    ) {
        String safeService = sanitizeOrUnknown(serviceId);
        String safeOutcome = sanitizeOrUnknown(outcome);
        boolean success = "success".equals(outcome);
        LoggingEventBuilder event = (success || "skipped".equals(outcome)) ? log.atInfo() : log.atWarn();
        event.addKeyValue("event_type", EVENT_OAUTH_BACKGROUND_REFRESH)
                .addKeyValue("owner_id", sanitize(ownerId))
                .addKeyValue("service_id", safeService)
                .addKeyValue("decision", safeOutcome)
                .addKeyValue("error_code", sanitizeOrUnknown(errorCode))
                .log("OAuth background token refresh");

        Counter.builder(METRIC_OAUTH_BACKGROUND_REFRESH)
                .tag("service", safeService)
                .tag("outcome", safeOutcome)
                .register(meterRegistry)
                .increment();
    }

    public void logOAuthKeysRotated(
            String activeKeyId,
            int rotatedCount,
            int skippedCount,
            int failedCount,
            String correlationId
    ) {
        log.atInfo()
                .addKeyValue("event_type", EVENT_OAUTH_KEYS_ROTATED)
                .addKeyValue("active_key_id", sanitize(activeKeyId))
                .addKeyValue("rotated_count", Math.max(0, rotatedCount))
                .addKeyValue("skipped_count", Math.max(0, skippedCount))
                .addKeyValue("failed_count", Math.max(0, failedCount))
                .addKeyValue("correlation_id", sanitize(correlationId))
                .addKeyValue("decision", failedCount > 0 ? "PARTIAL" : "COMPLETED")
                .log("OAuth token vault key rotation completed");
    }

    public void logOAuthUnlinked(
            String ownerId,
            String serviceId,
            int tokensDeleted,
            int pendingFlowsDeleted,
            String correlationId
    ) {
        log.atInfo()
                .addKeyValue("event_type", EVENT_OAUTH_UNLINKED)
                .addKeyValue("owner_id", sanitize(ownerId))
                .addKeyValue("service_id", sanitize(serviceId))
                .addKeyValue("tokens_deleted", Math.max(0, tokensDeleted))
                .addKeyValue("pending_flows_deleted", Math.max(0, pendingFlowsDeleted))
                .addKeyValue("correlation_id", sanitize(correlationId))
                .addKeyValue("decision", (tokensDeleted > 0 || pendingFlowsDeleted > 0) ? "UNLINKED" : "NOOP")
                .log("OAuth service unlinked");
    }

    public void logAuthRejected(String path, int httpStatus, String reason, String correlationId) {
        String safeReason = sanitizeOrUnknown(reason);
        log.atWarn()
                .addKeyValue("event_type", EVENT_AUTH_REJECTED)
                .addKeyValue("request_path", sanitize(path))
                .addKeyValue("http_status", httpStatus)
                .addKeyValue("decision", safeReason)
                .addKeyValue("correlation_id", sanitize(correlationId))
                .log("Inbound authentication or authorization rejected");

        String metricReason = KNOWN_AUTH_REJECTION_REASONS.contains(safeReason) ? safeReason : UNKNOWN_TAG;
        String metricStatus = (httpStatus >= 100 && httpStatus <= 599) ? String.valueOf(httpStatus) : UNKNOWN_TAG;
        Counter.builder(METRIC_AUTH_REJECTED)
                .tag("reason", metricReason)
                .tag("status", metricStatus)
                .register(meterRegistry)
                .increment();
    }

    private static void addExecutionContext(LoggingEventBuilder event, ExecutionContext context) {
        if (context == null) {
            return;
        }
        event.addKeyValue("trace_id", sanitize(context.correlationId()))
                .addKeyValue("correlation_id", sanitize(context.correlationId()))
                .addKeyValue("mcp_request_id", sanitize(context.mcpRequestId()))
                .addKeyValue("apilink_request_id", sanitize(context.apilinkRequestId()))
                .addKeyValue("owner_id", sanitize(context.ownerId()))
                .addKeyValue("actor_type", sanitize(context.actorType()))
                .addKeyValue("actor_id", sanitize(context.actorId()));
    }

    private static String sanitize(String value) {
        if (value == null || value.isEmpty()) {
            return "";
        }
        StringBuilder sb = new StringBuilder(Math.min(value.length(), MAX_SANITIZED_LENGTH));
        for (int i = 0; i < value.length(); i++) {
            char ch = value.charAt(i);
            if (Character.isISOControl(ch) || ch == '\u2028' || ch == '\u2029') {
                sb.append(' ');
            } else {
                sb.append(ch);
            }
        }
        String cleaned = sb.toString().trim();
        if (cleaned.length() > MAX_SANITIZED_LENGTH) {
            return cleaned.substring(0, MAX_SANITIZED_LENGTH);
        }
        return cleaned;
    }

    private static String sanitizeOrUnknown(String value) {
        String cleaned = sanitize(value);
        return cleaned.isEmpty() ? UNKNOWN_TAG : cleaned;
    }
}
