package io.github.agrosu.apilink.connector.openapi;

import java.net.URI;
import java.time.Duration;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import org.apache.hc.client5.http.config.RequestConfig;
import org.apache.hc.client5.http.impl.classic.HttpClients;
import org.apache.hc.core5.http.message.BasicClassicHttpResponse;
import org.apache.hc.core5.util.Timeout;
import org.junit.jupiter.api.Test;
import org.springframework.web.client.ResourceAccessException;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class BoundOpenApiTransportTest {

	private static final URI ORIGIN = URI.create("http://127.0.0.1");

	@Test
	@SuppressWarnings("deprecation")
	void configuresPoolConnectAndReadTimeoutsIndependently() throws Exception {
		var seen = new AtomicReference<RequestConfig>();
		var defaults = RequestConfig.custom().setConnectionRequestTimeout(Timeout.ofMilliseconds(700)).build();
		try (var client = HttpClients.custom()
			.setDefaultRequestConfig(defaults)
			.addExecInterceptorFirst("record-config", (request, scope, chain) -> {
				seen.set(scope.clientContext.getRequestConfig());
				return new BasicClassicHttpResponse(200);
			})
			.build(); var transport = new BoundOpenApiTransport(client, true)) {
			var binding = binding(Duration.ofSeconds(2));

			transport.exchange("catalog", binding,
					rest -> rest.get().uri(ORIGIN).exchange((request, response) -> response.getStatusCode()));

			assertThat(seen.get().getConnectionRequestTimeout()).isEqualTo(Timeout.ofMilliseconds(700));
			assertThat(seen.get().getConnectTimeout()).isEqualTo(Timeout.ofMilliseconds(100));
			assertThat(seen.get().getResponseTimeout()).isEqualTo(Timeout.ofMilliseconds(400));
		}
	}

	@Test
	void totalDeadlineInterruptsWorkAndPreventsLateDispatch() throws Exception {
		var released = new CountDownLatch(1);
		var interrupted = new CountDownLatch(1);
		try (var client = HttpClients.createMinimal(); var transport = new BoundOpenApiTransport(client, true)) {
			assertThatThrownBy(() -> transport.exchange("catalog", binding(Duration.ofMillis(500)), rest -> {
				try {
					released.await(5, TimeUnit.SECONDS);
				}
				catch (InterruptedException ex) {
					interrupted.countDown();
					Thread.currentThread().interrupt();
				}
				return rest.get().uri(ORIGIN).exchange((request, response) -> response.getStatusCode());
			})).isInstanceOf(ResourceAccessException.class).hasMessageContaining("total timeout");

			assertThat(interrupted.await(5, TimeUnit.SECONDS)).isTrue();
			String next = transport.exchange("catalog", binding(Duration.ofSeconds(2)), rest -> "available");
			assertThat(next).isEqualTo("available");
		}
		finally {
			released.countDown();
		}
	}

	private static OutboundBinding binding(Duration total) {
		return new OutboundBinding(ORIGIN, Set.of(ORIGIN.getHost()), Duration.ofMillis(100), Duration.ofMillis(400),
				total, null, null);
	}

}
