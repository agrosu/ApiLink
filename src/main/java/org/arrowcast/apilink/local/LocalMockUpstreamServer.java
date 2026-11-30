package org.arrowcast.apilink.local;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.arrowcast.apilink.config.ApiLinkProperties;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.SmartLifecycle;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Component;

/**
 * Local-only ({@code local & !prod}) mock OAuth 2.0 IdP and OpenAPI commerce server
 * bound to {@code 127.0.0.1:18089} when configured services point to {@code 127.0.0.1:18089}.
 * Enables local Docker Compose and packaged JAR smoke testing without external upstream dependencies.
 */
@Component
@Profile("local & !prod")
public class LocalMockUpstreamServer implements SmartLifecycle {

    public static final String LOCAL_HOST = "127.0.0.1";
    public static final int LOCAL_PORT = 18089;
    private static final String TARGET_AUTHORITY = LOCAL_HOST + ":" + LOCAL_PORT;

    private static final Logger log = LoggerFactory.getLogger(LocalMockUpstreamServer.class);

    private final ApiLinkProperties properties;
    private final AtomicBoolean running = new AtomicBoolean(false);
    private final AtomicInteger tokenSequence = new AtomicInteger();
    private final AtomicInteger noteSequence = new AtomicInteger();
    private volatile HttpServer server;

    public LocalMockUpstreamServer(ApiLinkProperties properties) {
        this.properties = Objects.requireNonNull(properties, "properties must not be null");
    }

    @Override
    public void start() {
        if (!shouldBindLocalPort() || !running.compareAndSet(false, true)) {
            return;
        }
        try {
            HttpServer httpServer = HttpServer.create(new InetSocketAddress(LOCAL_HOST, LOCAL_PORT), 0);
            httpServer.setExecutor(Executors.newFixedThreadPool(4));
            registerRoutes(httpServer);
            httpServer.start();
            this.server = httpServer;
            log.info("Started local mock OAuth 2.0 + OpenAPI commerce server on http://{}:{}", LOCAL_HOST, LOCAL_PORT);
        } catch (IOException ex) {
            running.set(false);
            throw new IllegalStateException("Failed to start LocalMockUpstreamServer on " + TARGET_AUTHORITY, ex);
        }
    }

    @Override
    public void stop() {
        if (running.compareAndSet(true, false)) {
            HttpServer current = this.server;
            this.server = null;
            if (current != null) {
                current.stop(0);
                log.info("Stopped local mock OAuth 2.0 + OpenAPI commerce server");
            }
        }
    }

    @Override
    public boolean isRunning() {
        return running.get();
    }

    private boolean shouldBindLocalPort() {
        for (ApiLinkProperties.ServiceConfig service : properties.services().values()) {
            if (containsTarget(service.baseUrl())) {
                return true;
            }
            if (service.auth() != null
                    && (containsTarget(service.auth().authorizeUrl()) || containsTarget(service.auth().tokenUrl()))) {
                return true;
            }
        }
        return false;
    }

    private static boolean containsTarget(String url) {
        return url != null && url.contains(TARGET_AUTHORITY);
    }

    private void registerRoutes(HttpServer httpServer) {
        httpServer.createContext("/oauth/authorize", this::handleAuthorize);
        httpServer.createContext("/oauth/token", this::handleToken);
        httpServer.createContext("/orders", this::handleOrders);
    }

    private void handleAuthorize(HttpExchange exchange) throws IOException {
        Map<String, String> query = parseQuery(exchange.getRequestURI().getRawQuery());
        String redirectUri = query.get("redirect_uri");
        String state = query.get("state");
        if (redirectUri == null || redirectUri.isBlank() || state == null || state.isBlank()) {
            sendJson(exchange, 400, "{\"error\":\"invalid_request\"}");
            return;
        }
        String code = "local-auth-code-" + tokenSequence.incrementAndGet();
        String sep = redirectUri.contains("?") ? "&" : "?";
        String location = redirectUri + sep
                + "code=" + URLEncoder.encode(code, StandardCharsets.UTF_8)
                + "&state=" + URLEncoder.encode(state, StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Location", location);
        exchange.sendResponseHeaders(302, -1);
        exchange.close();
    }

    private void handleToken(HttpExchange exchange) throws IOException {
        if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
            sendJson(exchange, 405, "{\"error\":\"method_not_allowed\"}");
            return;
        }
        exchange.getRequestBody().readAllBytes();
        int seq = tokenSequence.incrementAndGet();
        String payload = "{\"access_token\":\"local-access-token-" + seq
                + "\",\"refresh_token\":\"local-refresh-token-" + seq
                + "\",\"token_type\":\"Bearer\",\"expires_in\":3600,\"scope\":\"orders.read notes.write\"}";
        sendJson(exchange, 200, payload);
    }

    private void handleOrders(HttpExchange exchange) throws IOException {
        String auth = exchange.getRequestHeaders().getFirst("Authorization");
        if (auth == null || !auth.startsWith("Bearer ")) {
            sendJson(exchange, 401, "{\"code\":\"UNAUTHORIZED\",\"message\":\"Missing bearer token\"}");
            return;
        }
        String path = exchange.getRequestURI().getRawPath();
        String method = exchange.getRequestMethod();
        exchange.getResponseHeaders().set("X-Request-Id", "local-req-" + tokenSequence.incrementAndGet());

        if ("GET".equalsIgnoreCase(method) && "/orders".equals(path)) {
            String body = """
                    {"items":[{"id":"ord-1001","status":"PAID","totalCents":12900,"currency":"USD","email":"alice@example.com","phone":"+1-555-867-5309","notes":"Contact alice@example.com for delivery"},{"id":"ord-1002","status":"OPEN","totalCents":4500,"currency":"USD","email":"bob@example.com","phone":"(555) 234-5678","notes":"Standard shipping"}],"totalCount":2}
                    """.trim();
            sendJson(exchange, 200, body);
            return;
        }

        if ("POST".equalsIgnoreCase(method) && path.startsWith("/orders/") && path.endsWith("/notes")) {
            String orderId = path.substring("/orders/".length(), path.length() - "/notes".length());
            exchange.getRequestBody().readAllBytes();
            int noteId = noteSequence.incrementAndGet();
            String body = "{\"noteId\":\"note-" + noteId + "\",\"orderId\":\"" + escapeJson(orderId)
                    + "\",\"note\":\"Note recorded\",\"internal\":true}";
            sendJson(exchange, 201, body);
            return;
        }

        if ("GET".equalsIgnoreCase(method) && path.startsWith("/orders/")) {
            String orderId = path.substring("/orders/".length());
            String body = "{\"id\":\"" + escapeJson(orderId)
                    + "\",\"status\":\"PAID\",\"totalCents\":12900,\"currency\":\"USD\","
                    + "\"email\":\"alice@example.com\",\"phone\":\"+1-555-867-5309\",\"notes\":\"VIP order\"}";
            sendJson(exchange, 200, body);
            return;
        }

        sendJson(exchange, 404, "{\"code\":\"NOT_FOUND\",\"message\":\"Endpoint not found\"}");
    }

    private static void sendJson(HttpExchange exchange, int status, String json) throws IOException {
        byte[] bytes = json.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "application/json");
        exchange.sendResponseHeaders(status, bytes.length);
        try (OutputStream os = exchange.getResponseBody()) {
            os.write(bytes);
        }
    }

    private static Map<String, String> parseQuery(String rawQuery) {
        Map<String, String> result = new LinkedHashMap<>();
        if (rawQuery == null || rawQuery.isBlank()) {
            return result;
        }
        for (String pair : rawQuery.split("&")) {
            int eq = pair.indexOf('=');
            if (eq > 0) {
                String key = URLDecoder.decode(pair.substring(0, eq), StandardCharsets.UTF_8);
                String value = URLDecoder.decode(pair.substring(eq + 1), StandardCharsets.UTF_8);
                result.put(key, value);
            }
        }
        return result;
    }

    private static String escapeJson(String input) {
        return input.replace("\\", "\\\\").replace("\"", "\\\"");
    }
}
