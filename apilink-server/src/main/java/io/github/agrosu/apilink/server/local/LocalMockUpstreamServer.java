package io.github.agrosu.apilink.server.local;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import io.github.agrosu.apilink.config.ApiLinkProperties;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.SmartLifecycle;
import org.springframework.stereotype.Component;

@Component
@ConditionalOnLocalOnlyProfile
public class LocalMockUpstreamServer implements SmartLifecycle {

	public static final String LOCAL_HOST = "127.0.0.1";

	public static final int LOCAL_PORT = 18089;

	private static final Logger log = LoggerFactory.getLogger(LocalMockUpstreamServer.class);

	private final ApiLinkProperties properties;

	private final int bindPort;

	private final Object lifecycleLock = new Object();

	private final AtomicBoolean running = new AtomicBoolean(false);

	private final AtomicInteger tokenSequence = new AtomicInteger();

	private final AtomicInteger noteSequence = new AtomicInteger();

	private final AtomicInteger threadSequence = new AtomicInteger();

	private volatile HttpServer server;

	private volatile ExecutorService executor;

	@Autowired
	public LocalMockUpstreamServer(ApiLinkProperties properties) {
		this(properties, LOCAL_PORT);
	}

	LocalMockUpstreamServer(ApiLinkProperties properties, int bindPort) {
		this.properties = Objects.requireNonNull(properties, "properties must not be null");
		if (bindPort < 0 || bindPort > 65_535) {
			throw new IllegalArgumentException("bindPort must be between 0 and 65535");
		}
		this.bindPort = bindPort;
	}

	int boundPort() {
		HttpServer current = this.server;
		return current == null ? -1 : current.getAddress().getPort();
	}

	@Override
	public void start() {
		synchronized (lifecycleLock) {
			if (!shouldBindLocalPort() || running.get()) {
				return;
			}
			HttpServer httpServer = null;
			ExecutorService pool = null;
			try {
				httpServer = HttpServer.create(new InetSocketAddress(LOCAL_HOST, bindPort), 0);
				pool = Executors.newFixedThreadPool(4, runnable -> {
					Thread thread = new Thread(runnable, "apilink-local-mock-" + threadSequence.incrementAndGet());
					thread.setDaemon(true);
					return thread;
				});
				httpServer.setExecutor(pool);
				registerRoutes(httpServer);
				httpServer.start();
				this.server = httpServer;
				this.executor = pool;
				running.set(true);
				log.info("Started local mock OAuth 2.0 + OpenAPI commerce server on http://{}:{}", LOCAL_HOST,
						httpServer.getAddress().getPort());
			}
			catch (IOException | RuntimeException ex) {
				cleanupFailedStart(httpServer, pool);
				throw new IllegalStateException(
						"Failed to start LocalMockUpstreamServer on " + LOCAL_HOST + ":" + bindPort, ex);
			}
		}
	}

	private void cleanupFailedStart(HttpServer httpServer, ExecutorService pool) {
		if (httpServer != null) {
			httpServer.stop(0);
		}
		if (pool != null) {
			pool.shutdownNow();
		}
		this.server = null;
		this.executor = null;
		running.set(false);
	}

	@Override
	public void stop() {
		synchronized (lifecycleLock) {
			if (!running.compareAndSet(true, false)) {
				return;
			}
			HttpServer currentServer = this.server;
			ExecutorService currentExecutor = this.executor;
			this.server = null;
			this.executor = null;
			if (currentServer != null) {
				currentServer.stop(0);
				log.info("Stopped local mock OAuth 2.0 + OpenAPI commerce server");
			}
			if (currentExecutor != null) {
				currentExecutor.shutdownNow();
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

	private boolean containsTarget(String url) {
		if (url == null || url.isBlank()) {
			return false;
		}
		try {
			URI uri = URI.create(url.trim());
			return LOCAL_HOST.equals(uri.getHost()) && (uri.getPort() == bindPort || bindPort == 0);
		}
		catch (IllegalArgumentException ex) {
			return false;
		}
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
		if (isBlankOrHasCrLf(redirectUri) || state == null || state.isBlank()) {
			sendJson(exchange, 400, "{\"error\":\"invalid_request\"}");
			return;
		}
		URI parsedRedirect = parseValidRedirectUri(redirectUri);
		if (parsedRedirect == null) {
			sendJson(exchange, 400, "{\"error\":\"invalid_redirect_uri\"}");
			return;
		}
		String code = "local-auth-code-" + tokenSequence.incrementAndGet();
		String sep = parsedRedirect.getRawQuery() != null ? "&" : "?";
		String location = parsedRedirect + sep + "code=" + URLEncoder.encode(code, StandardCharsets.UTF_8) + "&state="
				+ URLEncoder.encode(state, StandardCharsets.UTF_8);
		exchange.getResponseHeaders().set("Location", location);
		exchange.sendResponseHeaders(302, -1);
		exchange.close();
	}

	private static boolean isBlankOrHasCrLf(String value) {
		return value == null || value.isBlank() || value.indexOf('\r') >= 0 || value.indexOf('\n') >= 0;
	}

	private static URI parseValidRedirectUri(String redirectUri) {
		URI parsed;
		try {
			parsed = URI.create(redirectUri.trim());
		}
		catch (IllegalArgumentException ex) {
			return null;
		}
		String scheme = parsed.getScheme();
		boolean httpScheme = "http".equalsIgnoreCase(scheme) || "https".equalsIgnoreCase(scheme);
		if (!httpScheme || parsed.getHost() == null || parsed.getHost().isBlank() || parsed.getRawFragment() != null) {
			return null;
		}
		return parsed;
	}

	private void handleToken(HttpExchange exchange) throws IOException {
		if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
			sendJson(exchange, 405, "{\"error\":\"method_not_allowed\"}");
			return;
		}
		exchange.getRequestBody().readAllBytes();
		int seq = tokenSequence.incrementAndGet();
		String payload = "{\"access_token\":\"local-access-token-" + seq + "\",\"refresh_token\":\"local-refresh-token-"
				+ seq + "\",\"token_type\":\"Bearer\",\"expires_in\":3600,\"scope\":\"orders.read notes.write\"}";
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
			sendOrdersList(exchange);
		}
		else if ("POST".equalsIgnoreCase(method) && path.startsWith("/orders/") && path.endsWith("/notes")) {
			sendCreatedOrderNote(exchange, path);
		}
		else if ("GET".equalsIgnoreCase(method) && path.startsWith("/orders/")) {
			sendSingleOrder(exchange, path.substring("/orders/".length()));
		}
		else {
			sendJson(exchange, 404, "{\"code\":\"NOT_FOUND\",\"message\":\"Endpoint not found\"}");
		}
	}

	private static void sendOrdersList(HttpExchange exchange) throws IOException {
		String body = """
				{"items":[{"id":"ord-1001","status":"PAID","totalCents":12900,"currency":"USD","email":"alice@example.com","phone":"+1-555-867-5309","notes":"Contact alice@example.com for delivery"},{"id":"ord-1002","status":"OPEN","totalCents":4500,"currency":"USD","email":"bob@example.com","phone":"(555) 234-5678","notes":"Standard shipping"}],"totalCount":2}
				"""
			.trim();
		sendJson(exchange, 200, body);
	}

	private void sendCreatedOrderNote(HttpExchange exchange, String path) throws IOException {
		String orderId = path.substring("/orders/".length(), path.length() - "/notes".length());
		exchange.getRequestBody().readAllBytes();
		int noteId = noteSequence.incrementAndGet();
		String body = "{\"noteId\":\"note-" + noteId + "\",\"orderId\":\"" + escapeJson(orderId)
				+ "\",\"note\":\"Note recorded\",\"internal\":true}";
		sendJson(exchange, 201, body);
	}

	private static void sendSingleOrder(HttpExchange exchange, String orderId) throws IOException {
		String body = "{\"id\":\"" + escapeJson(orderId)
				+ "\",\"status\":\"PAID\",\"totalCents\":12900,\"currency\":\"USD\","
				+ "\"email\":\"alice@example.com\",\"phone\":\"+1-555-867-5309\",\"notes\":\"VIP order\"}";
		sendJson(exchange, 200, body);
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
