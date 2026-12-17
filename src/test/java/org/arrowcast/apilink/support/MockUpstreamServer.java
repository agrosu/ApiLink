package org.arrowcast.apilink.support;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

/**
 * Reusable JDK {@link HttpServer}-based mock OAuth 2.0 IdP and OpenAPI upstream server
 * bound to {@code 127.0.0.1:0} for deterministic integration tests.
 */
public final class MockUpstreamServer implements AutoCloseable {

    public enum RefreshMode {
        ROTATE_REFRESH,
        OMIT_REFRESH,
        INVALID_GRANT,
        SERVER_ERROR,
        RATE_LIMIT
    }

    private final HttpServer server;
    private final int port;

    private final AtomicReference<RefreshMode> refreshMode = new AtomicReference<>(RefreshMode.ROTATE_REFRESH);
    private final AtomicInteger tokenExchangeCalls = new AtomicInteger();
    private final AtomicInteger clientCredentialsCalls = new AtomicInteger();
    private final AtomicInteger refreshCalls = new AtomicInteger();
    private final AtomicInteger refreshSequence = new AtomicInteger();
    private final AtomicInteger openApiCalls = new AtomicInteger();
    private final AtomicInteger tokenDelayMs = new AtomicInteger(0);
    private final AtomicReference<String> lastRefreshTokenReceived = new AtomicReference<>();
    private final AtomicReference<Map<String, String>> lastTokenFormParams = new AtomicReference<>(Map.of());
    private final AtomicReference<String> lastAuthHeader = new AtomicReference<>();
    private final AtomicReference<Integer> openApiStatusOverride = new AtomicReference<>(null);
    private final AtomicReference<Boolean> failNextOpenApiWith401 = new AtomicReference<>(false);
    private final AtomicReference<String> openApiBodyOverride = new AtomicReference<>(null);
    private final AtomicReference<String> retryAfterHeaderOverride = new AtomicReference<>("45");

    private MockUpstreamServer() throws IOException {
        this.server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        this.server.setExecutor(Executors.newCachedThreadPool());
        this.port = server.getAddress().getPort();
        registerRoutes();
        this.server.start();
    }

    public static MockUpstreamServer start() throws IOException {
        return new MockUpstreamServer();
    }

    public int port() {
        return port;
    }

    public String baseUrl() {
        return "http://127.0.0.1:" + port;
    }

    public String authorizeUrl() {
        return baseUrl() + "/oauth/authorize";
    }

    public String tokenUrl() {
        return baseUrl() + "/oauth/token";
    }

    public void setRefreshMode(RefreshMode mode) {
        this.refreshMode.set(mode);
    }

    public void setTokenDelayMs(int delayMs) {
        this.tokenDelayMs.set(delayMs);
    }

    public void setOpenApiStatusOverride(Integer status) {
        this.openApiStatusOverride.set(status);
    }

    public void setFailNextOpenApiWith401(boolean failOnce) {
        this.failNextOpenApiWith401.set(failOnce);
    }

    public void setOpenApiBodyOverride(String body) {
        this.openApiBodyOverride.set(body);
    }

    public void setRetryAfterHeaderOverride(String retryAfter) {
        this.retryAfterHeaderOverride.set(retryAfter);
    }

    public void resetCounters() {
        tokenExchangeCalls.set(0);
        clientCredentialsCalls.set(0);
        refreshCalls.set(0);
        openApiCalls.set(0);
        lastRefreshTokenReceived.set(null);
        lastTokenFormParams.set(Map.of());
        lastAuthHeader.set(null);
        openApiStatusOverride.set(null);
        failNextOpenApiWith401.set(false);
        openApiBodyOverride.set(null);
    }

    public int tokenExchangeCalls() {
        return tokenExchangeCalls.get();
    }

    public int clientCredentialsCalls() {
        return clientCredentialsCalls.get();
    }

    public int refreshCalls() {
        return refreshCalls.get();
    }

    public int openApiCalls() {
        return openApiCalls.get();
    }

    public String lastRefreshTokenReceived() {
        return lastRefreshTokenReceived.get();
    }

    public Map<String, String> lastTokenFormParams() {
        return lastTokenFormParams.get();
    }

    public String lastAuthHeader() {
        return lastAuthHeader.get();
    }

    private void registerRoutes() {
        server.createContext("/oauth/token", this::handleTokenEndpoint);
        server.createContext("/orders", this::handleOrdersEndpoint);
        server.createContext("/products", this::handleGenericOkEndpoint);
    }

    private void handleTokenEndpoint(HttpExchange exchange) throws IOException {
        int delay = tokenDelayMs.get();
        if (delay > 0) {
            try {
                Thread.sleep(delay);
            } catch (InterruptedException ignored) {
                Thread.currentThread().interrupt();
            }
        }

        String rawBody = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
        Map<String, String> form = parseForm(rawBody);
        lastTokenFormParams.set(form);
        lastAuthHeader.set(exchange.getRequestHeaders().getFirst("Authorization"));

        String grantType = form.getOrDefault("grant_type", "");
        if ("authorization_code".equals(grantType)) {
            int seq = tokenExchangeCalls.incrementAndGet();
            String json = """
                    {
                      "access_token": "access-initial-%d",
                      "refresh_token": "refresh-initial-%d",
                      "token_type": "Bearer",
                      "expires_in": 3600,
                      "refresh_token_expires_in": 86400,
                      "scope": "orders.read notes.write"
                    }
                    """.formatted(seq, seq);
            writeJson(exchange, 200, json);
            return;
        }

        if ("refresh_token".equals(grantType)) {
            refreshCalls.incrementAndGet();
            lastRefreshTokenReceived.set(form.get("refresh_token"));
            int seq = refreshSequence.incrementAndGet();

            switch (refreshMode.get()) {
                case ROTATE_REFRESH -> writeJson(exchange, 200, """
                        {
                          "access_token": "access-refreshed-%d",
                          "refresh_token": "refresh-rotated-%d",
                          "token_type": "Bearer",
                          "expires_in": 3600,
                          "x_refresh_token_expires_in": 86400
                        }
                        """.formatted(seq, seq));
                case OMIT_REFRESH -> writeJson(exchange, 200, """
                        {
                          "access_token": "access-omitted-refresh-%d",
                          "token_type": "Bearer",
                          "expires_in": 3600
                        }
                        """.formatted(seq));
                case INVALID_GRANT -> writeJson(exchange, 400, """
                        {"error":"invalid_grant","error_description":"refresh token revoked"}
                        """);
                case SERVER_ERROR -> writeJson(exchange, 503, """
                        {"error":"temporarily_unavailable"}
                        """);
                case RATE_LIMIT -> {
                    exchange.getResponseHeaders().add("Retry-After", retryAfterHeaderOverride.get());
                    writeJson(exchange, 429, """
                            {"error":"slow_down"}
                            """);
                }
            }
            return;
        }

        if ("client_credentials".equals(grantType)) {
            int seq = clientCredentialsCalls.incrementAndGet();
            String scope = form.getOrDefault("scope", "orders.read");
            // RFC 6749 §4.4.3: client_credentials responses must not include refresh_token
            String json = """
                    {
                      "access_token": "cc-access-%d",
                      "token_type": "Bearer",
                      "expires_in": 3600,
                      "scope": "%s"
                    }
                    """.formatted(seq, scope);
            writeJson(exchange, 200, json);
            return;
        }

        writeJson(exchange, 400, "{\"error\":\"unsupported_grant_type\"}");
    }

    private void handleOrdersEndpoint(HttpExchange exchange) throws IOException {
        openApiCalls.incrementAndGet();
        lastAuthHeader.set(exchange.getRequestHeaders().getFirst("Authorization"));
        exchange.getResponseHeaders().add("X-Request-Id", "mock-up-req-" + openApiCalls.get());

        if (Boolean.TRUE.equals(failNextOpenApiWith401.getAndSet(false))) {
            writeJson(exchange, 401, "{\"error\":\"token_expired\"}");
            return;
        }

        Integer overrideStatus = openApiStatusOverride.get();
        if (overrideStatus != null) {
            if (overrideStatus == 204) {
                exchange.sendResponseHeaders(204, -1);
                exchange.close();
                return;
            }
            if (overrideStatus == 429) {
                exchange.getResponseHeaders().add("Retry-After", retryAfterHeaderOverride.get());
            }
            String body = openApiBodyOverride.get() != null
                    ? openApiBodyOverride.get()
                    : "{\"error\":\"simulated status " + overrideStatus + "\"}";
            writeJson(exchange, overrideStatus, body);
            return;
        }

        String body = openApiBodyOverride.get();
        if (body == null) {
            body = """
                    {
                      "items": [
                        {
                          "id": "ord-1001",
                          "status": "PAID",
                          "totalCents": 4999,
                          "currency": "USD",
                          "email": "alice@example.com",
                          "phone": "+1-555-010-9999",
                          "notes": "Contact alice@example.com for delivery"
                        }
                      ],
                      "totalCount": 1
                    }
                    """;
        }
        writeJson(exchange, 200, body);
    }

    private void handleGenericOkEndpoint(HttpExchange exchange) throws IOException {
        openApiCalls.incrementAndGet();
        lastAuthHeader.set(exchange.getRequestHeaders().getFirst("Authorization"));
        writeJson(exchange, 200, "{\"ok\":true}");
    }

    private static void writeJson(HttpExchange exchange, int status, String json) throws IOException {
        byte[] bytes = json.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().add("Content-Type", "application/json");
        exchange.sendResponseHeaders(status, bytes.length);
        try (OutputStream os = exchange.getResponseBody()) {
            os.write(bytes);
        }
    }

    private static Map<String, String> parseForm(String raw) {
        Map<String, String> params = new LinkedHashMap<>();
        if (raw == null || raw.isBlank()) {
            return params;
        }
        for (String pair : raw.split("&")) {
            int eq = pair.indexOf('=');
            if (eq > 0) {
                String k = URLDecoder.decode(pair.substring(0, eq), StandardCharsets.UTF_8);
                String v = URLDecoder.decode(pair.substring(eq + 1), StandardCharsets.UTF_8);
                params.put(k, v);
            }
        }
        return params;
    }

    @Override
    public void close() {
        server.stop(0);
    }
}
