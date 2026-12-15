package org.arrowcast.apilink.oauth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import com.sun.net.httpserver.HttpServer;
import org.apache.hc.client5.http.impl.classic.CloseableHttpClient;
import org.arrowcast.apilink.config.ApiLinkProperties;
import org.arrowcast.apilink.http.BoundedStreamReader;
import org.arrowcast.apilink.http.SharedHttpClientConfig;
import org.arrowcast.apilink.http.SsrfIpValidator;
import org.arrowcast.apilink.http.SsrfValidatingDnsResolver;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.ObjectMapper;

class OAuth2TokenClientTest {

    private static final Instant NOW = Instant.parse("2026-12-15T12:00:00Z");
    private static final Clock FIXED_CLOCK = Clock.fixed(NOW, ZoneOffset.UTC);

    private HttpServer server;
    private CloseableHttpClient oauthHttpClient;
    private CloseableHttpClient openApiHttpClient;
    private OAuth2TokenClient client;

    private final AtomicInteger responseStatus = new AtomicInteger(200);
    private final AtomicReference<String> responseBody = new AtomicReference<>("{}");

    @BeforeEach
    void setUp() throws Exception {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/oauth/token", exchange -> {
            exchange.getRequestBody().readAllBytes();
            byte[] bytes = responseBody.get().getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().set("Content-Type", "application/json");
            exchange.sendResponseHeaders(responseStatus.get(), bytes.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(bytes);
            }
        });
        server.start();

        String baseUrl = "http://127.0.0.1:" + server.getAddress().getPort();
        ApiLinkProperties props = buildProperties(baseUrl);
        SsrfValidatingDnsResolver dns = new SsrfValidatingDnsResolver(new SsrfIpValidator(true));
        oauthHttpClient = SharedHttpClientConfig.buildOAuthHttpClient(dns);
        openApiHttpClient = SharedHttpClientConfig.buildOpenApiHttpClient(dns, props);
        SharedHttpClientConfig.ServiceRestClients clients =
                SharedHttpClientConfig.buildServiceRestClients(oauthHttpClient, openApiHttpClient, props, true);

        client = new OAuth2TokenClient(props, clients, new BoundedStreamReader(), new ObjectMapper(), FIXED_CLOCK);
    }

    @AfterEach
    void tearDown() throws Exception {
        if (server != null) {
            server.stop(0);
        }
        if (oauthHttpClient != null) {
            oauthHttpClient.close();
        }
        if (openApiHttpClient != null) {
            openApiHttpClient.close();
        }
    }

    @Test
    void handlesNonScalarJsonErrorAndTokenFieldsWithoutUncaughtRuntimeException() {
        responseStatus.set(400);
        responseBody.set("{\"error\":{\"code\":\"nested_obj\"}}");
        assertThatThrownBy(() -> client.refreshAccessToken("shop", "ref-1"))
                .isInstanceOf(OAuth2TokenClient.TokenExchangeException.class)
                .extracting(ex -> ((OAuth2TokenClient.TokenExchangeException) ex).errorCode())
                .isEqualTo("upstream_http_400");

        responseStatus.set(200);
        responseBody.set("{\"access_token\":[\"unexpected-array\"]}");
        assertThatThrownBy(() -> client.refreshAccessToken("shop", "ref-1"))
                .isInstanceOf(OAuth2TokenClient.TokenExchangeException.class)
                .extracting(ex -> ((OAuth2TokenClient.TokenExchangeException) ex).errorCode())
                .isEqualTo("missing_access_token");
    }

    @Test
    void clampsExtremeExpiresInValuesToPreventInstantAndDatabaseOverflow() {
        responseStatus.set(200);
        responseBody.set("{\"access_token\":\"tok-ok\",\"refresh_token\":\"ref-ok\",\"token_type\":\"Bearer\","
                + "\"expires_in\":9223372036854775807,\"refresh_token_expires_in\":9223372036854775807}");

        OAuth2TokenClient.TokenResponse res = client.refreshAccessToken("shop", "ref-1");
        assertThat(res.accessTokenExpiresAt()).isEqualTo(NOW.plusSeconds(OAuth2TokenClient.MAX_EXPIRES_IN_SECONDS));
        assertThat(res.refreshTokenExpiresAt()).isEqualTo(NOW.plusSeconds(OAuth2TokenClient.MAX_EXPIRES_IN_SECONDS));
    }

    @Test
    void rejectsOverlongOrCrLfTokenTypeAndCrLfAccessToken() {
        responseStatus.set(200);
        responseBody.set("{\"access_token\":\"tok-ok\",\"token_type\":\"" + "B".repeat(33) + "\"}");
        assertThatThrownBy(() -> client.refreshAccessToken("shop", "ref-1"))
                .isInstanceOf(OAuth2TokenClient.TokenExchangeException.class)
                .extracting(ex -> ((OAuth2TokenClient.TokenExchangeException) ex).errorCode())
                .isEqualTo("invalid_token_type");

        responseBody.set("{\"access_token\":\"tok-ok\",\"token_type\":\"Bearer\\r\\nX-Evil: 1\"}");
        assertThatThrownBy(() -> client.refreshAccessToken("shop", "ref-1"))
                .isInstanceOf(OAuth2TokenClient.TokenExchangeException.class)
                .extracting(ex -> ((OAuth2TokenClient.TokenExchangeException) ex).errorCode())
                .isEqualTo("invalid_token_type");

        responseBody.set("{\"access_token\":\"tok\\r\\nX-Evil: 1\",\"token_type\":\"Bearer\"}");
        assertThatThrownBy(() -> client.refreshAccessToken("shop", "ref-1"))
                .isInstanceOf(OAuth2TokenClient.TokenExchangeException.class)
                .extracting(ex -> ((OAuth2TokenClient.TokenExchangeException) ex).errorCode())
                .isEqualTo("invalid_access_token");
    }

    private static ApiLinkProperties buildProperties(String baseUrl) {
        ApiLinkProperties.ServiceConfig shop = new ApiLinkProperties.ServiceConfig(
                "classpath:specs/local-mock-commerce-oas30.yaml",
                "e1aaf788e85cc2f8d6ff5dc9e4441338c07ff3b7c5ab96a097e40bf397b723f8",
                baseUrl,
                List.of("127.0.0.1"),
                3000,
                15000,
                new ApiLinkProperties.AuthConfig(
                        "oauth2-authorization-code",
                        baseUrl + "/oauth/authorize",
                        baseUrl + "/oauth/token",
                        "client-1",
                        "secret-1",
                        "client_secret_basic",
                        List.of("orders.read"),
                        " ",
                        true,
                        60,
                        Map.of(),
                        Map.of(),
                        null, null, null
                ),
                new ApiLinkProperties.ExposeConfig(List.of("listOrders"), List.of(), List.of())
        );
        return new ApiLinkProperties(
                1,
                new ApiLinkProperties.SecurityProperties(List.of("m".repeat(32)), List.of("a".repeat(32)), 65536, List.of()),
                new ApiLinkProperties.OAuthProperties(true, baseUrl, 300, 30, "v1", Map.of()),
                ApiLinkProperties.DefaultsProperties.standard(),
                Map.of("shop", shop)
        );
    }
}
