package org.arrowcast.apilink.security;

import java.io.BufferedReader;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.Enumeration;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ReadListener;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletInputStream;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;
import jakarta.servlet.http.HttpServletResponse;
import org.arrowcast.apilink.gateway.AuditLogger;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.web.filter.OncePerRequestFilter;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

/**
 * Non-{@code @Component} security guard filter instantiated inside {@link SecurityConfig}
 * on the {@code /mcp/**} chain. Enforces:
 * <ul>
 *     <li>Optional {@code Origin} allowlist (rejects cross-origin browser requests with {@code 403})</li>
 *     <li>Bounded inbound body reading up to {@code mcp-max-request-bytes} (including chunked requests,
 *         returning {@code 413} on breach)</li>
 *     <li>Reusable-body {@link HttpServletRequestWrapper} and JSON-RPC metadata extraction into
 *         request attributes for downstream audit and MCP transport context extraction</li>
 * </ul>
 */
public final class McpRequestGuardFilter extends OncePerRequestFilter {

    public static final String ATTR_CORRELATION_ID = "apilink.correlationId";
    public static final String ATTR_MCP_REQUEST_ID = "apilink.mcpRequestId";
    public static final String ATTR_MCP_METHOD = "apilink.mcpMethod";
    public static final String ATTR_MCP_TOOL_NAME = "apilink.mcpToolName";

    private static final int HTTP_PAYLOAD_TOO_LARGE = 413;

    private final int maxRequestBytes;
    private final Set<String> allowedOriginsLower;
    private final ObjectMapper objectMapper;
    private final AuditLogger auditLogger;

    public McpRequestGuardFilter(
            int maxRequestBytes,
            List<String> allowedOrigins,
            ObjectMapper objectMapper,
            AuditLogger auditLogger
    ) {
        if (maxRequestBytes <= 0) {
            throw new IllegalArgumentException("maxRequestBytes must be > 0");
        }
        this.maxRequestBytes = maxRequestBytes;
        this.allowedOriginsLower = (allowedOrigins == null ? List.<String>of() : allowedOrigins).stream()
                .filter(o -> o != null && !o.isBlank())
                .map(o -> o.trim().toLowerCase(Locale.ROOT))
                .collect(Collectors.toUnmodifiableSet());
        this.objectMapper = Objects.requireNonNull(objectMapper, "objectMapper must not be null");
        this.auditLogger = Objects.requireNonNull(auditLogger, "auditLogger must not be null");
    }

    @Override
    protected void doFilterInternal(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain filterChain
    ) throws ServletException, IOException {
        String correlationId = resolveCorrelationId(request);
        request.setAttribute(ATTR_CORRELATION_ID, correlationId);

        // 1. Enforce Origin allowlist (fail-closed on duplicate, blank, or unlisted Origin headers)
        Enumeration<String> origins = request.getHeaders(HttpHeaders.ORIGIN);
        if (origins != null && origins.hasMoreElements()) {
            String firstOrigin = origins.nextElement();
            boolean hasDuplicate = origins.hasMoreElements();
            boolean validOrigin = !hasDuplicate
                    && firstOrigin != null
                    && !firstOrigin.isBlank()
                    && allowedOriginsLower.contains(firstOrigin.trim().toLowerCase(Locale.ROOT));
            if (!validOrigin) {
                auditLogger.logAuthRejected(request.getRequestURI(), HttpServletResponse.SC_FORBIDDEN,
                        "DISALLOWED_MCP_ORIGIN", correlationId);
                writeError(response, HttpServletResponse.SC_FORBIDDEN, "DISALLOWED_MCP_ORIGIN");
                return;
            }
        }

        // 2. Fast-fail on Content-Length exceeding maxRequestBytes
        long declaredLength = request.getContentLengthLong();
        if (declaredLength > maxRequestBytes) {
            auditLogger.logAuthRejected(request.getRequestURI(), HTTP_PAYLOAD_TOO_LARGE,
                    "MCP_PAYLOAD_TOO_LARGE", correlationId);
            writeError(response, HTTP_PAYLOAD_TOO_LARGE, "MCP_PAYLOAD_TOO_LARGE");
            return;
        }

        // 3. Read stream bounded to maxRequestBytes (handles chunked requests without Content-Length)
        byte[] bodyBytes = readBounded(request.getInputStream(), maxRequestBytes);
        if (bodyBytes == null) {
            auditLogger.logAuthRejected(request.getRequestURI(), HTTP_PAYLOAD_TOO_LARGE,
                    "MCP_PAYLOAD_TOO_LARGE", correlationId);
            writeError(response, HTTP_PAYLOAD_TOO_LARGE, "MCP_PAYLOAD_TOO_LARGE");
            return;
        }

        // 4. Parse JSON-RPC metadata into request attributes
        extractJsonRpcAttributes(bodyBytes, request);

        // 5. Wrap request so downstream Spring AI transport can read the cached body
        CachedBodyHttpServletRequest wrapped = new CachedBodyHttpServletRequest(request, bodyBytes);
        filterChain.doFilter(wrapped, response);
    }

    private void extractJsonRpcAttributes(byte[] bodyBytes, HttpServletRequest request) {
        if (bodyBytes.length == 0) {
            return;
        }
        try {
            JsonNode root = objectMapper.readTree(bodyBytes);
            if (root == null || !root.isObject()) {
                return;
            }
            JsonNode idNode = root.get("id");
            if (idNode != null && !idNode.isNull() && idNode.isValueNode()) {
                request.setAttribute(ATTR_MCP_REQUEST_ID, idNode.asString());
            }
            JsonNode methodNode = root.get("method");
            if (methodNode != null && methodNode.isString()) {
                request.setAttribute(ATTR_MCP_METHOD, methodNode.asString());
            }
            JsonNode paramsNode = root.get("params");
            if (paramsNode != null && paramsNode.isObject()) {
                JsonNode nameNode = paramsNode.get("name");
                if (nameNode != null && nameNode.isString()) {
                    request.setAttribute(ATTR_MCP_TOOL_NAME, nameNode.asString());
                }
            }
        } catch (RuntimeException ignored) {
            // Leave malformed JSON to the MCP transport JSON-RPC error handler
        }
    }

    private static byte[] readBounded(InputStream inputStream, int maxBytes) throws IOException {
        if (inputStream == null) {
            return new byte[0];
        }
        ByteArrayOutputStream out = new ByteArrayOutputStream(Math.min(4096, maxBytes));
        byte[] buffer = new byte[4096];
        int total = 0;
        int read;
        while ((read = inputStream.read(buffer)) != -1) {
            if (read > maxBytes - total) {
                return null;
            }
            total += read;
            out.write(buffer, 0, read);
        }
        return out.toByteArray();
    }

    /**
     * Resolves and sanitizes an inbound {@code X-Correlation-Id} header (stripping control
     * characters and capping length at 128 chars), generating a random UUID when absent or blank.
     */
    public static String resolveCorrelationId(HttpServletRequest request) {
        if (request != null) {
            String header = request.getHeader("X-Correlation-Id");
            if (header != null && !header.isBlank()) {
                StringBuilder sb = new StringBuilder(Math.min(header.length(), 128));
                for (int i = 0; i < header.length(); i++) {
                    char ch = header.charAt(i);
                    if (ch < 0x20 || ch == 0x7F || ch == '\u2028' || ch == '\u2029') {
                        sb.append(' ');
                    } else {
                        sb.append(ch);
                    }
                }
                String cleaned = sb.toString().trim();
                if (!cleaned.isEmpty()) {
                    return cleaned.length() > 128 ? cleaned.substring(0, 128) : cleaned;
                }
            }
        }
        return UUID.randomUUID().toString();
    }

    private static void writeError(HttpServletResponse response, int status, String code) throws IOException {
        response.setStatus(status);
        response.setHeader(HttpHeaders.CACHE_CONTROL, "no-store");
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
        response.setCharacterEncoding(StandardCharsets.UTF_8.name());
        response.getWriter().write("{\"error\":\"" + code + "\"}");
    }

    private static final class CachedBodyHttpServletRequest extends HttpServletRequestWrapper {

        private final byte[] body;

        private CachedBodyHttpServletRequest(HttpServletRequest request, byte[] body) {
            super(request);
            this.body = body;
        }

        @Override
        public int getContentLength() {
            return body.length;
        }

        @Override
        public long getContentLengthLong() {
            return body.length;
        }

        @Override
        public ServletInputStream getInputStream() {
            ByteArrayInputStream bais = new ByteArrayInputStream(body);
            return new ServletInputStream() {
                @Override
                public boolean isFinished() {
                    return bais.available() == 0;
                }

                @Override
                public boolean isReady() {
                    return true;
                }

                @Override
                public void setReadListener(ReadListener readListener) {
                    // Synchronous Tomcat servlet transport
                }

                @Override
                public int read() {
                    return bais.read();
                }

                @Override
                public int read(byte[] b, int off, int len) {
                    return bais.read(b, off, len);
                }
            };
        }

        @Override
        public BufferedReader getReader() {
            return new BufferedReader(new InputStreamReader(getInputStream(), StandardCharsets.UTF_8));
        }
    }
}
