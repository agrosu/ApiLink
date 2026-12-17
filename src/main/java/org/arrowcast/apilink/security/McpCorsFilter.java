package org.arrowcast.apilink.security;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Collections;
import java.util.Enumeration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import io.github.bucket4j.Bandwidth;
import io.github.bucket4j.Bucket;
import io.github.bucket4j.ConsumptionProbe;
import io.github.bucket4j.TimeMeter;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.arrowcast.apilink.gateway.AuditLogger;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Non-{@code @Component} pre-auth opt-in fail-closed CORS filter instantiated strictly on
 * Chain 1 ({@code /mcp}, {@code /mcp/**}) inside {@link SecurityConfig}.
 * <ul>
 *     <li>When {@code apilink.security.allowed-mcp-origins} is empty, emits zero {@code Access-Control-*}
 *         headers and lets requests fail closed downstream.</li>
 *     <li>Enforces case-insensitive exact origin matching and fail-closed duplicate-{@code Origin}
 *         rejection.</li>
 *     <li>Handles unauthenticated {@code OPTIONS} preflights with a bounded per-IP rate limit
 *         ({@value #PREFLIGHT_REQUESTS_PER_MINUTE} req/min, max {@value #MAX_PREFLIGHT_IP_BUCKETS} entries)
 *         and strict method/header allowlists.</li>
 *     <li>Never sets {@code Access-Control-Allow-Credentials: true}.</li>
 * </ul>
 */
public final class McpCorsFilter extends OncePerRequestFilter {

    public static final int PREFLIGHT_REQUESTS_PER_MINUTE = 120;
    public static final long MAX_PREFLIGHT_IP_BUCKETS = 10_000L;
    public static final String ALLOW_METHODS = "POST, OPTIONS";
    public static final String ALLOW_HEADERS =
            "Authorization, Content-Type, Accept, Mcp-Protocol-Version, X-Correlation-Id";
    public static final String EXPOSE_HEADERS = "X-Correlation-Id";
    public static final String MAX_AGE_SECONDS = "600";
    public static final String PREFLIGHT_VARY =
            "Origin, Access-Control-Request-Method, Access-Control-Request-Headers";

    private static final Set<String> ALLOWED_METHODS_UPPER = Set.of("POST", "OPTIONS");
    private static final Set<String> ALLOWED_HEADERS_LOWER = Set.of(
            "authorization",
            "content-type",
            "accept",
            "mcp-protocol-version",
            "x-correlation-id"
    );
    private static final long NANOS_PER_SECOND = 1_000_000_000L;

    private final Map<String, String> allowedOriginsByLower;
    private final AuditLogger auditLogger;
    private final int preflightRequestsPerMinute;
    private final TimeMeter timeMeter;
    private final Cache<String, Bucket> preflightBuckets;

    public McpCorsFilter(List<String> allowedOrigins, AuditLogger auditLogger) {
        this(allowedOrigins, auditLogger, PREFLIGHT_REQUESTS_PER_MINUTE, MAX_PREFLIGHT_IP_BUCKETS,
                TimeMeter.SYSTEM_MILLISECONDS);
    }

    McpCorsFilter(
            List<String> allowedOrigins,
            AuditLogger auditLogger,
            int preflightRequestsPerMinute,
            long maxPreflightIpBuckets,
            TimeMeter timeMeter
    ) {
        this.auditLogger = Objects.requireNonNull(auditLogger, "auditLogger must not be null");
        this.preflightRequestsPerMinute = preflightRequestsPerMinute;
        this.timeMeter = Objects.requireNonNull(timeMeter, "timeMeter must not be null");

        Map<String, String> originsMap = new LinkedHashMap<>();
        if (allowedOrigins != null) {
            for (String origin : allowedOrigins) {
                if (origin != null && !origin.isBlank()) {
                    String trimmed = origin.trim();
                    originsMap.putIfAbsent(trimmed.toLowerCase(Locale.ROOT), trimmed);
                }
            }
        }
        this.allowedOriginsByLower = Collections.unmodifiableMap(originsMap);
        this.preflightBuckets = Caffeine.newBuilder()
                .ticker(timeMeter::currentTimeNanos)
                .maximumSize(Math.max(1L, maxPreflightIpBuckets))
                .expireAfterAccess(Duration.ofMinutes(10))
                .build();
    }

    @Override
    protected void doFilterInternal(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain filterChain
    ) throws ServletException, IOException {
        if (allowedOriginsByLower.isEmpty()) {
            filterChain.doFilter(request, response);
            return;
        }

        OriginCheck originCheck = checkOrigin(request);
        boolean isPreflight = "OPTIONS".equalsIgnoreCase(request.getMethod())
                && originCheck.present()
                && hasNonEmptyHeader(request, HttpHeaders.ACCESS_CONTROL_REQUEST_METHOD);

        if (isPreflight) {
            handlePreflight(request, response, originCheck);
            return;
        }

        if (originCheck.present() && originCheck.valid()) {
            response.setHeader(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN, originCheck.matchedOrigin());
            response.setHeader(HttpHeaders.ACCESS_CONTROL_EXPOSE_HEADERS, EXPOSE_HEADERS);
            response.setHeader(HttpHeaders.VARY, HttpHeaders.ORIGIN);
        }

        filterChain.doFilter(request, response);
    }

    private void handlePreflight(
            HttpServletRequest request,
            HttpServletResponse response,
            OriginCheck originCheck
    ) throws IOException {
        String correlationId = McpRequestGuardFilter.resolveCorrelationId(request);

        // 1. Bounded per-IP preflight rate limit
        String clientIp = request.getRemoteAddr() == null ? "unknown" : request.getRemoteAddr();
        Bucket bucket = preflightBuckets.get(clientIp, ignored -> createPreflightBucket());
        ConsumptionProbe probe = bucket.tryConsumeAndReturnRemaining(1L);
        if (!probe.isConsumed()) {
            long retryAfter = Math.max(1L, (probe.getNanosToWaitForRefill() + NANOS_PER_SECOND - 1L) / NANOS_PER_SECOND);
            auditLogger.logAuthRejected(
                    request.getRequestURI(), 429, "CORS_PREFLIGHT_RATE_LIMITED", correlationId);
            response.setStatus(429);
            response.setHeader(HttpHeaders.RETRY_AFTER, String.valueOf(retryAfter));
            response.setHeader(HttpHeaders.CACHE_CONTROL, "no-store");
            response.setHeader(HttpHeaders.VARY, PREFLIGHT_VARY);
            response.setContentType(MediaType.APPLICATION_JSON_VALUE);
            response.setCharacterEncoding(StandardCharsets.UTF_8.name());
            response.getWriter().write("{\"error\":\"CORS_PREFLIGHT_RATE_LIMITED\"}");
            return;
        }

        // 2. Origin allowlist (rejects duplicate, blank, or unlisted Origin)
        if (!originCheck.valid()) {
            auditLogger.logAuthRejected(
                    request.getRequestURI(), HttpServletResponse.SC_FORBIDDEN, "DISALLOWED_MCP_ORIGIN", correlationId);
            writeForbidden(response, "DISALLOWED_MCP_ORIGIN");
            return;
        }

        // 3. Requested method check
        if (!isRequestedMethodAllowed(request)) {
            auditLogger.logAuthRejected(
                    request.getRequestURI(), HttpServletResponse.SC_FORBIDDEN, "DISALLOWED_CORS_METHOD", correlationId);
            writeForbidden(response, "DISALLOWED_CORS_METHOD");
            return;
        }

        // 4. Requested headers check
        if (!areRequestedHeadersAllowed(request)) {
            auditLogger.logAuthRejected(
                    request.getRequestURI(), HttpServletResponse.SC_FORBIDDEN, "DISALLOWED_CORS_HEADER", correlationId);
            writeForbidden(response, "DISALLOWED_CORS_HEADER");
            return;
        }

        // 5. Valid preflight -> 204 No Content with exact allow headers (Access-Control-Allow-Credentials omitted)
        response.setStatus(HttpServletResponse.SC_NO_CONTENT);
        response.setHeader(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN, originCheck.matchedOrigin());
        response.setHeader(HttpHeaders.ACCESS_CONTROL_ALLOW_METHODS, ALLOW_METHODS);
        response.setHeader(HttpHeaders.ACCESS_CONTROL_ALLOW_HEADERS, ALLOW_HEADERS);
        response.setHeader(HttpHeaders.ACCESS_CONTROL_EXPOSE_HEADERS, EXPOSE_HEADERS);
        response.setHeader(HttpHeaders.ACCESS_CONTROL_MAX_AGE, MAX_AGE_SECONDS);
        response.setHeader(HttpHeaders.VARY, PREFLIGHT_VARY);
    }

    private OriginCheck checkOrigin(HttpServletRequest request) {
        Enumeration<String> origins = request.getHeaders(HttpHeaders.ORIGIN);
        if (origins == null || !origins.hasMoreElements()) {
            return new OriginCheck(false, false, null);
        }
        String first = origins.nextElement();
        if (origins.hasMoreElements() || first == null || first.isBlank()) {
            return new OriginCheck(true, false, null);
        }
        String matched = allowedOriginsByLower.get(first.trim().toLowerCase(Locale.ROOT));
        return matched != null
                ? new OriginCheck(true, true, matched)
                : new OriginCheck(true, false, null);
    }

    private static boolean isRequestedMethodAllowed(HttpServletRequest request) {
        Enumeration<String> methods = request.getHeaders(HttpHeaders.ACCESS_CONTROL_REQUEST_METHOD);
        if (methods == null || !methods.hasMoreElements()) {
            return false;
        }
        String first = methods.nextElement();
        if (methods.hasMoreElements() || first == null || first.isBlank()) {
            return false;
        }
        return ALLOWED_METHODS_UPPER.contains(first.trim().toUpperCase(Locale.ROOT));
    }

    private static boolean areRequestedHeadersAllowed(HttpServletRequest request) {
        Enumeration<String> headers = request.getHeaders(HttpHeaders.ACCESS_CONTROL_REQUEST_HEADERS);
        if (headers == null) {
            return true;
        }
        while (headers.hasMoreElements()) {
            String raw = headers.nextElement();
            if (raw == null || raw.isBlank()) {
                continue;
            }
            for (String token : raw.split(",")) {
                String trimmed = token.trim();
                if (trimmed.isEmpty()) {
                    continue;
                }
                if (!ALLOWED_HEADERS_LOWER.contains(trimmed.toLowerCase(Locale.ROOT))) {
                    return false;
                }
            }
        }
        return true;
    }

    private static boolean hasNonEmptyHeader(HttpServletRequest request, String headerName) {
        Enumeration<String> values = request.getHeaders(headerName);
        if (values == null) {
            return false;
        }
        while (values.hasMoreElements()) {
            String v = values.nextElement();
            if (v != null && !v.isBlank()) {
                return true;
            }
        }
        return false;
    }

    private Bucket createPreflightBucket() {
        return Bucket.builder()
                .withCustomTimePrecision(timeMeter)
                .addLimit(Bandwidth.builder()
                        .capacity(preflightRequestsPerMinute)
                        .refillGreedy(preflightRequestsPerMinute, Duration.ofMinutes(1))
                        .build())
                .build();
    }

    private static void writeForbidden(HttpServletResponse response, String code) throws IOException {
        response.setStatus(HttpServletResponse.SC_FORBIDDEN);
        response.setHeader(HttpHeaders.CACHE_CONTROL, "no-store");
        response.setHeader(HttpHeaders.VARY, PREFLIGHT_VARY);
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
        response.setCharacterEncoding(StandardCharsets.UTF_8.name());
        response.getWriter().write("{\"error\":\"" + code + "\"}");
    }

    private record OriginCheck(boolean present, boolean valid, String matchedOrigin) {
    }
}
