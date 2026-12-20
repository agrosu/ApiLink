package io.github.agrosu.apilink.server.local;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.List;
import java.util.Map;

import io.github.agrosu.apilink.config.ApiLinkProperties;
import org.junit.jupiter.api.Test;

class LocalMockUpstreamServerTest {

	private static final String SHA = "e1aaf788e85cc2f8d6ff5dc9e4441338c07ff3b7c5ab96a097e40bf397b723f8";

	private static ApiLinkProperties propertiesTargeting(String baseUrl, String authorizeUrl, String tokenUrl) {
		ApiLinkProperties.ServiceConfig shop = new ApiLinkProperties.ServiceConfig(
				"classpath:specs/local-mock-commerce-oas30.yaml", SHA, baseUrl, List.of("127.0.0.1"), 3000, 15000,
				new ApiLinkProperties.AuthConfig("oauth2-authorization-code", authorizeUrl, tokenUrl, "client",
						"secret", "client_secret_basic", List.of("orders.read"), " ", true, 60, Map.of(), Map.of(),
						null, null, null),
				new ApiLinkProperties.ExposeConfig(List.of("listOrders"), List.of(), List.of()));
		return new ApiLinkProperties(1,
				new ApiLinkProperties.SecurityProperties(List.of("m".repeat(32)), List.of("a".repeat(32)), 65536,
						List.of()),
				new ApiLinkProperties.OAuthProperties(true, "http://127.0.0.1:8080", 300, 30, "v1", Map.of()),
				ApiLinkProperties.DefaultsProperties.standard(), Map.of("shop", shop));
	}

	@Test
	void rejectsInvalidBindPortAndSkipsStartWhenNoServiceTargetsLocalMock() {
		ApiLinkProperties remoteProps = propertiesTargeting("https://api.example.com",
				"https://auth.example.com/authorize", "https://auth.example.com/token");
		assertThatThrownBy(() -> new LocalMockUpstreamServer(remoteProps, -1))
			.isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(() -> new LocalMockUpstreamServer(remoteProps, 70_000))
			.isInstanceOf(IllegalArgumentException.class);

		LocalMockUpstreamServer server = new LocalMockUpstreamServer(remoteProps);
		server.start();
		assertThat(server.isRunning()).isFalse();
		assertThat(server.boundPort()).isEqualTo(-1);
		server.stop();
	}

	@Test
	void servesOAuthAndOrdersRoutesOnEphemeralPortAndHandlesLifecycleIdempotently() throws Exception {
		ApiLinkProperties props = propertiesTargeting("http://127.0.0.1:18089",
				"http://127.0.0.1:18089/oauth/authorize", "http://127.0.0.1:18089/oauth/token");
		LocalMockUpstreamServer server = new LocalMockUpstreamServer(props, 0);
		server.start();
		server.start();
		try {
			assertThat(server.isRunning()).isTrue();
			int port = server.boundPort();
			assertThat(port).isPositive();
			String base = "http://127.0.0.1:" + port;
			HttpClient client = HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER).build();

			// /oauth/authorize valid with and without existing query
			HttpResponse<String> authOk = client.send(HttpRequest
				.newBuilder(
						URI.create(base + "/oauth/authorize?redirect_uri=http%3A%2F%2F127.0.0.1%3A8080%2Fcb&state=s1"))
				.GET()
				.build(), HttpResponse.BodyHandlers.ofString());
			assertThat(authOk.statusCode()).isEqualTo(302);
			assertThat(authOk.headers().firstValue("Location").orElse("")).contains("?code=local-auth-code-")
				.contains("&state=s1");

			HttpResponse<String> authWithQuery = client.send(HttpRequest
				.newBuilder(URI
					.create(base + "/oauth/authorize?redirect_uri=http%3A%2F%2F127.0.0.1%3A8080%2Fcb%3Fx%3D1&state=s2"))
				.GET()
				.build(), HttpResponse.BodyHandlers.ofString());
			assertThat(authWithQuery.statusCode()).isEqualTo(302);
			assertThat(authWithQuery.headers().firstValue("Location").orElse("")).contains("&code=local-auth-code-");

			// /oauth/authorize error branches
			assertThat(client
				.send(HttpRequest.newBuilder(URI.create(base + "/oauth/authorize")).GET().build(),
						HttpResponse.BodyHandlers.ofString())
				.statusCode()).isEqualTo(400);
			assertThat(client
				.send(HttpRequest.newBuilder(URI.create(base + "/oauth/authorize?redirect_uri=ftp://bad&state=s"))
					.GET()
					.build(), HttpResponse.BodyHandlers.ofString())
				.statusCode()).isEqualTo(400);
			assertThat(client
				.send(HttpRequest.newBuilder(URI.create(base + "/oauth/authorize?redirect_uri=http://%5Bbad&state=s"))
					.GET()
					.build(), HttpResponse.BodyHandlers.ofString())
				.statusCode()).isEqualTo(400);

			// /oauth/token GET -> 405, POST -> 200
			assertThat(client
				.send(HttpRequest.newBuilder(URI.create(base + "/oauth/token")).GET().build(),
						HttpResponse.BodyHandlers.ofString())
				.statusCode()).isEqualTo(405);
			HttpResponse<String> tokenOk = client.send(HttpRequest.newBuilder(URI.create(base + "/oauth/token"))
				.POST(HttpRequest.BodyPublishers.ofString("grant_type=authorization_code"))
				.build(), HttpResponse.BodyHandlers.ofString());
			assertThat(tokenOk.statusCode()).isEqualTo(200);
			assertThat(tokenOk.body()).contains("local-access-token-");

			// /orders auth + CRUD branches
			assertThat(client
				.send(HttpRequest.newBuilder(URI.create(base + "/orders")).GET().build(),
						HttpResponse.BodyHandlers.ofString())
				.statusCode()).isEqualTo(401);

			HttpResponse<String> listOk = client.send(HttpRequest.newBuilder(URI.create(base + "/orders"))
				.header("Authorization", "Bearer tok")
				.GET()
				.build(), HttpResponse.BodyHandlers.ofString());
			assertThat(listOk.statusCode()).isEqualTo(200);
			assertThat(listOk.body()).contains("ord-1001");

			HttpResponse<String> getOk = client.send(HttpRequest.newBuilder(URI.create(base + "/orders/ord-99"))
				.header("Authorization", "Bearer tok")
				.GET()
				.build(), HttpResponse.BodyHandlers.ofString());
			assertThat(getOk.statusCode()).isEqualTo(200);
			assertThat(getOk.body()).contains("ord-99");

			HttpResponse<String> noteOk = client.send(HttpRequest.newBuilder(URI.create(base + "/orders/ord-99/notes"))
				.header("Authorization", "Bearer tok")
				.POST(HttpRequest.BodyPublishers.ofString("{\"note\":\"hi\"}"))
				.build(), HttpResponse.BodyHandlers.ofString());
			assertThat(noteOk.statusCode()).isEqualTo(201);
			assertThat(noteOk.body()).contains("note-");

			assertThat(client
				.send(HttpRequest.newBuilder(URI.create(base + "/orders"))
					.header("Authorization", "Bearer tok")
					.DELETE()
					.build(), HttpResponse.BodyHandlers.ofString())
				.statusCode()).isEqualTo(404);
		}
		finally {
			server.stop();
			server.stop();
			assertThat(server.isRunning()).isFalse();
		}
	}

}
