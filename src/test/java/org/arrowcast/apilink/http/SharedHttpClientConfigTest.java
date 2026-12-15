package org.arrowcast.apilink.http;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.zip.GZIPOutputStream;

import com.sun.net.httpserver.HttpServer;
import org.apache.hc.client5.http.impl.classic.CloseableHttpClient;
import org.arrowcast.apilink.config.ApiLinkProperties;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.web.client.ResourceAccessException;
import org.springframework.web.client.RestClient;

class SharedHttpClientConfigTest {

    private static final String VALID_SHA256 = "e1aaf788e85cc2f8d6ff5dc9e4441338c07ff3b7c5ab96a097e40bf397b723f8";

    private HttpServer server;
    private int port;
    private final AtomicInteger redirectTargetHits = new AtomicInteger();
    private final AtomicInteger flakyHits = new AtomicInteger();
    private byte[] gzipPayload;
    private CloseableHttpClient oauthClient;
    private CloseableHttpClient openApiClient;

    @BeforeEach
    void setUp() throws Exception {
        gzipPayload = gzip("{\"hello\":\"compressed\"}");
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.setExecutor(Executors.newCachedThreadPool());
        port = server.getAddress().getPort();

        server.createContext("/redirect", exchange -> {
            exchange.getResponseHeaders().add("Location", "http://127.0.0.1:" + port + "/redirect-target");
            exchange.sendResponseHeaders(302, -1);
            exchange.close();
        });
        server.createContext("/redirect-target", exchange -> {
            redirectTargetHits.incrementAndGet();
            byte[] body = "{\"followed\":true}".getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        server.createContext("/drop-connection", exchange -> {
            flakyHits.incrementAndGet();
            exchange.close();
        });
        server.createContext("/gzip", exchange -> {
            exchange.getResponseHeaders().add("Content-Encoding", "gzip");
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, gzipPayload.length);
            exchange.getResponseBody().write(gzipPayload);
            exchange.close();
        });
        server.createContext("/slow", exchange -> {
            try {
                Thread.sleep(600);
            } catch (InterruptedException ignored) {
                Thread.currentThread().interrupt();
            }
            byte[] body = "{\"ok\":true}".getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        server.createContext("/exact-1mb", exchange -> {
            byte[] body = new byte[BoundedStreamReader.DEFAULT_MAX_BYTES];
            exchange.sendResponseHeaders(200, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        server.createContext("/over-1mb-chunked", exchange -> {
            exchange.sendResponseHeaders(200, 0);
            byte[] chunk = new byte[65_536];
            for (int i = 0; i < 17; i++) {
                exchange.getResponseBody().write(chunk);
            }
            exchange.close();
        });

        server.start();
    }

    @AfterEach
    void tearDown() throws Exception {
        if (oauthClient != null) {
            oauthClient.close();
        }
        if (openApiClient != null) {
            openApiClient.close();
        }
        if (server != null) {
            server.stop(0);
        }
    }

    @Test
    void disablesRedirectsRetriesAndAutoDecompressionAndEnforcesPerServiceIsolationAndTimeouts() {
        ApiLinkProperties properties = testProperties();
        SsrfValidatingDnsResolver dnsResolver = new SsrfValidatingDnsResolver(new SsrfIpValidator(true));
        oauthClient = SharedHttpClientConfig.buildOAuthHttpClient(dnsResolver);
        openApiClient = SharedHttpClientConfig.buildOpenApiHttpClient(dnsResolver, properties);

        SharedHttpClientConfig.ServiceRestClients clients = SharedHttpClientConfig.buildServiceRestClients(
                oauthClient, openApiClient, properties, true);

        RestClient fastTimeoutClient = clients.openApiClient("fast");
        RestClient patientClient = clients.openApiClient("patient");
        RestClient isolatedClient = clients.openApiClient("other");

        // 1. Redirect handling disabled
        int redirectStatus = patientClient.get()
                .uri("http://127.0.0.1:" + port + "/redirect")
                .exchange((req, res) -> res.getStatusCode().value());
        assertThat(redirectStatus).isEqualTo(302);
        assertThat(redirectTargetHits.get()).isZero();

        // 2. Automatic retries disabled
        assertThatThrownBy(() -> patientClient.get()
                .uri("http://127.0.0.1:" + port + "/drop-connection")
                .exchange((req, res) -> res.getStatusCode().value()))
                .isInstanceOf(ResourceAccessException.class);
        assertThat(flakyHits.get()).isEqualTo(1);

        // 3. Auto-decompression disabled (raw gzip bytes preserved untouched)
        BoundedStreamReader reader = new BoundedStreamReader();
        byte[] rawGzip = patientClient.get()
                .uri("http://127.0.0.1:" + port + "/gzip")
                .exchange((req, res) -> reader.read(res.getBody(), BoundedStreamReader.DEFAULT_MAX_BYTES));
        assertThat(rawGzip).isEqualTo(gzipPayload);

        // 4. Per-service AllowedHostsInterceptor isolation
        assertThatThrownBy(() -> isolatedClient.get()
                .uri("http://127.0.0.1:" + port + "/gzip")
                .exchange((req, res) -> res.getStatusCode().value()))
                .isInstanceOf(SsrfBlockedException.class)
                .hasMessageContaining("not in allowed-hosts");

        // 5. Per-service read timeout wiring
        assertThatThrownBy(() -> fastTimeoutClient.get()
                .uri("http://127.0.0.1:" + port + "/slow")
                .exchange((req, res) -> res.getStatusCode().value()))
                .isInstanceOf(ResourceAccessException.class);

        int slowStatus = patientClient.get()
                .uri("http://127.0.0.1:" + port + "/slow")
                .exchange((req, res) -> res.getStatusCode().value());
        assertThat(slowStatus).isEqualTo(200);

        // 6. Streaming via RestClient.exchange into BoundedStreamReader
        byte[] exactOneMb = patientClient.get()
                .uri("http://127.0.0.1:" + port + "/exact-1mb")
                .exchange((req, res) -> reader.read(
                        res.getBody(), res.getHeaders().getContentLength(), BoundedStreamReader.DEFAULT_MAX_BYTES));
        assertThat(exactOneMb).hasSize(BoundedStreamReader.DEFAULT_MAX_BYTES);

        assertThatThrownBy(() -> patientClient.get()
                .uri("http://127.0.0.1:" + port + "/over-1mb-chunked")
                .exchange((req, res) -> reader.read(
                        res.getBody(), res.getHeaders().getContentLength(), BoundedStreamReader.DEFAULT_MAX_BYTES)))
                .isInstanceOf(ResponseTooLargeException.class);
    }

    @Test
    void allowedHostsInterceptorBlocksHttpRawIpsUserinfoAndUnlistedHostsInProdMode() {
        AllowedHostsInterceptor interceptor = new AllowedHostsInterceptor(
                "shop", List.of("api.shop.example.com"), false);

        interceptor.validateUri(URI.create("https://api.shop.example.com/v1/orders"));

        assertThatThrownBy(() -> interceptor.validateUri(URI.create("http://api.shop.example.com/v1/orders")))
                .isInstanceOf(SsrfBlockedException.class);
        assertThatThrownBy(() -> interceptor.validateUri(URI.create("https://169.254.170.2/v2/credentials")))
                .isInstanceOf(SsrfBlockedException.class);
        assertThatThrownBy(() -> interceptor.validateUri(URI.create("https://127.1/admin")))
                .isInstanceOf(SsrfBlockedException.class);
        assertThatThrownBy(() -> interceptor.validateUri(URI.create("https://0177.0.0.1/admin")))
                .isInstanceOf(SsrfBlockedException.class);
        assertThatThrownBy(() -> interceptor.validateUri(URI.create("https://0x7f.0.0.1/admin")))
                .isInstanceOf(SsrfBlockedException.class);
        assertThatThrownBy(() -> interceptor.validateUri(URI.create("https://2130706433/admin")))
                .isInstanceOf(SsrfBlockedException.class);
        assertThatThrownBy(() -> interceptor.validateUri(URI.create("https://user:pass@api.shop.example.com/v1/orders")))
                .isInstanceOf(SsrfBlockedException.class);
        assertThatThrownBy(() -> interceptor.validateUri(URI.create("https://evil.example.com/v1/orders")))
                .isInstanceOf(SsrfBlockedException.class);

        assertThat(SsrfIpValidator.isRawIpLiteral("127.1")).isTrue();
        assertThat(SsrfIpValidator.isRawIpLiteral("169.254.43518")).isTrue();
        assertThat(SsrfIpValidator.isRawIpLiteral("0177.0.0.1")).isTrue();
        assertThat(SsrfIpValidator.isRawIpLiteral("0x7f.0.0.1")).isTrue();
        assertThat(SsrfIpValidator.isRawIpLiteral("127.0.0.1.")).isTrue();
        assertThat(SsrfIpValidator.isRawIpLiteral("[::1]")).isTrue();
        assertThat(SsrfIpValidator.isRawIpLiteral("api.shop.example.com")).isFalse();
        assertThat(SsrfIpValidator.isRawIpLiteral("v2.123.example.com")).isFalse();

        // IPv6 bracket normalization under local profile: unbracketed "::1" matches http://[::1]:18089
        AllowedHostsInterceptor localIpv6Interceptor = new AllowedHostsInterceptor("local-v6", List.of("::1"), true);
        localIpv6Interceptor.validateUri(URI.create("http://[::1]:18089/orders"));
        assertThat(SsrfIpValidator.normalizeHostForMatch("[::1]")).isEqualTo("::1");
        assertThat(SsrfIpValidator.normalizeHostForMatch("::1")).isEqualTo("::1");

        // Null service entry in map does not throw NPE in SharedHttpClientConfig builders
        Map<String, ApiLinkProperties.ServiceConfig> withNull = new java.util.LinkedHashMap<>();
        withNull.put("broken", null);
        ApiLinkProperties propsWithNull = new ApiLinkProperties(
                1,
                new ApiLinkProperties.SecurityProperties(List.of("m".repeat(32)), List.of("a".repeat(32)), 65536, List.of()),
                new ApiLinkProperties.OAuthProperties(false, "", 300, 30, "v1", Map.of()),
                ApiLinkProperties.DefaultsProperties.standard(),
                withNull
        );
        SsrfValidatingDnsResolver dns = new SsrfValidatingDnsResolver(new SsrfIpValidator(true));
        try (CloseableHttpClient oAuth = SharedHttpClientConfig.buildOAuthHttpClient(dns);
             CloseableHttpClient openApi = SharedHttpClientConfig.buildOpenApiHttpClient(dns, propsWithNull)) {
            SharedHttpClientConfig.ServiceRestClients built =
                    SharedHttpClientConfig.buildServiceRestClients(oAuth, openApi, propsWithNull, true);
            assertThat(built.openApiClients()).isEmpty();
        } catch (IOException ex) {
            throw new RuntimeException(ex);
        }
    }

    private ApiLinkProperties testProperties() {
        ApiLinkProperties.AuthConfig staticAuth = new ApiLinkProperties.AuthConfig(
                "static-header", null, null, null, null, null,
                null, null, null, null, null, null,
                "Authorization", "Bearer ", "test-token");
        ApiLinkProperties.ExposeConfig expose = new ApiLinkProperties.ExposeConfig(
                List.of("listOrders"), List.of(), List.of());

        ApiLinkProperties.ServiceConfig fast = new ApiLinkProperties.ServiceConfig(
                "classpath:specs/local-mock-commerce-oas30.yaml", VALID_SHA256,
                "http://127.0.0.1:" + port, List.of("127.0.0.1"), 500, 150, staticAuth, expose);
        ApiLinkProperties.ServiceConfig patient = new ApiLinkProperties.ServiceConfig(
                "classpath:specs/local-mock-commerce-oas30.yaml", VALID_SHA256,
                "http://127.0.0.1:" + port, List.of("127.0.0.1"), 1000, 3000, staticAuth, expose);
        ApiLinkProperties.ServiceConfig other = new ApiLinkProperties.ServiceConfig(
                "classpath:specs/local-mock-commerce-oas30.yaml", VALID_SHA256,
                "https://api.other.example.test", List.of("api.other.example.test"), 1000, 3000, staticAuth, expose);

        return new ApiLinkProperties(
                1,
                new ApiLinkProperties.SecurityProperties(List.of("mcp-token"), List.of("admin-token"), 65536, List.of()),
                new ApiLinkProperties.OAuthProperties(false, "", 300, 30, "v1", Map.of()),
                ApiLinkProperties.DefaultsProperties.standard(),
                Map.of("fast", fast, "patient", patient, "other", other)
        );
    }

    private static byte[] gzip(String text) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try (GZIPOutputStream gz = new GZIPOutputStream(out)) {
            gz.write(text.getBytes(StandardCharsets.UTF_8));
        }
        return out.toByteArray();
    }
}
