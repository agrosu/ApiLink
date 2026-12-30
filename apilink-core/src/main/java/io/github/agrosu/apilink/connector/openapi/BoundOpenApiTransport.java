package io.github.agrosu.apilink.connector.openapi;

import java.io.InterruptedIOException;
import java.net.SocketTimeoutException;
import java.net.URI;
import java.time.Duration;
import java.util.Map;
import java.util.concurrent.CancellationException;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.FutureTask;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.SynchronousQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Function;

import io.github.agrosu.apilink.http.AllowedHostsInterceptor;
import org.apache.hc.client5.http.classic.methods.HttpUriRequestBase;
import org.apache.hc.client5.http.config.Configurable;
import org.apache.hc.client5.http.config.RequestConfig;
import org.apache.hc.client5.http.impl.classic.CloseableHttpClient;
import org.apache.hc.client5.http.protocol.HttpClientContext;
import org.apache.hc.core5.http.ClassicHttpRequest;
import org.apache.hc.core5.util.Timeout;
import org.slf4j.MDC;
import org.springframework.http.HttpMethod;
import org.springframework.http.client.HttpComponentsClientHttpRequestFactory;
import org.springframework.web.client.ResourceAccessException;
import org.springframework.web.client.RestClient;

/** Applies request-local time limits without changing shared connection pool settings. */
final class BoundOpenApiTransport implements AutoCloseable {

	private static final int MAX_IN_FLIGHT = 64;

	private final CloseableHttpClient httpClient;

	private final RequestConfig defaultConfig;

	private final boolean allowLoopback;

	private final Map<Exchange, FutureTask<?>> inFlight = new ConcurrentHashMap<>();

	private final ThreadPoolExecutor executor = new ThreadPoolExecutor(0, MAX_IN_FLIGHT, 30, TimeUnit.SECONDS,
			new SynchronousQueue<>(), Thread.ofVirtual().name("apilink-bound-http-", 0).factory());

	BoundOpenApiTransport(CloseableHttpClient httpClient, boolean allowLoopback) {
		this.httpClient = httpClient;
		this.allowLoopback = allowLoopback;
		this.defaultConfig = httpClient instanceof Configurable configurable && configurable.getConfig() != null
				? configurable.getConfig() : RequestConfig.DEFAULT;
	}

	<T> T exchange(String serviceId, OutboundBinding binding, Function<RestClient, T> action) {
		Exchange exchange = new Exchange(binding);
		var loggingContext = MDC.getCopyOfContextMap();
		var task = new FutureTask<>(() -> {
			if (loggingContext != null) {
				MDC.setContextMap(loggingContext);
			}
			try {
				return action.apply(client(serviceId, exchange));
			}
			finally {
				MDC.clear();
			}
		});
		inFlight.put(exchange, task);
		try {
			executor.execute(task);
			T result = task.get(exchange.remainingNanos(), TimeUnit.NANOSECONDS);
			if (exchange.remainingNanos() <= 0) {
				throw new TimeoutException();
			}
			return result;
		}
		catch (TimeoutException ex) {
			exchange.cancel();
			task.cancel(true);
			throw deadlineExceeded();
		}
		catch (InterruptedException ex) {
			exchange.cancel();
			task.cancel(true);
			Thread.currentThread().interrupt();
			throw new ResourceAccessException("Interrupted while waiting for upstream request",
					new InterruptedIOException());
		}
		catch (ExecutionException ex) {
			return propagate(ex.getCause());
		}
		catch (CancellationException ex) {
			throw new ResourceAccessException("Upstream request was cancelled");
		}
		catch (RejectedExecutionException ex) {
			throw new ResourceAccessException("Upstream request capacity is exhausted");
		}
		finally {
			inFlight.remove(exchange);
		}
	}

	private RestClient client(String serviceId, Exchange exchange) {
		var factory = new HttpComponentsClientHttpRequestFactory(httpClient) {
			@Override
			protected ClassicHttpRequest createHttpUriRequest(HttpMethod method, URI uri) {
				var request = new HttpUriRequestBase(method.name(), uri);
				exchange.attach(request);
				return request;
			}
		};
		factory.setHttpContextFactory((method, uri) -> exchange.context(defaultConfig));
		var hosts = new AllowedHostsInterceptor(serviceId, exchange.binding.allowedHosts(), allowLoopback);
		return RestClient.builder().requestFactory(factory).requestInterceptor(hosts).build();
	}

	@Override
	public void close() {
		executor.shutdown();
		inFlight.forEach((exchange, task) -> {
			exchange.cancel();
			task.cancel(true);
		});
		executor.shutdownNow();
	}

	private static <T> T propagate(Throwable failure) {
		if (failure instanceof RuntimeException runtime) {
			throw runtime;
		}
		if (failure instanceof Error error) {
			throw error;
		}
		throw new IllegalStateException("Upstream request failed", failure);
	}

	private static ResourceAccessException deadlineExceeded() {
		return new ResourceAccessException("Upstream request exceeded its total timeout", new SocketTimeoutException());
	}

	private static final class Exchange {

		private final OutboundBinding binding;

		private final long deadline;

		private final AtomicReference<HttpUriRequestBase> request = new AtomicReference<>();

		private final AtomicBoolean cancelled = new AtomicBoolean();

		Exchange(OutboundBinding binding) {
			this.binding = binding;
			this.deadline = System.nanoTime() + binding.totalTimeout().toNanos();
		}

		long remainingNanos() {
			return deadline - System.nanoTime();
		}

		void attach(HttpUriRequestBase request) {
			this.request.set(request);
			if (cancelled.get() || remainingNanos() <= 0) {
				request.cancel();
				throw deadlineExceeded();
			}
		}

		void cancel() {
			cancelled.set(true);
			HttpUriRequestBase current = request.get();
			if (current != null) {
				current.cancel();
			}
		}

		// HC5 5.6.5 uses this per-request override when connecting a pooled endpoint.
		@SuppressWarnings("deprecation")
		HttpClientContext context(RequestConfig defaults) {
			long remaining = remainingNanos();
			if (cancelled.get() || remaining <= 0) {
				throw deadlineExceeded();
			}
			long remainingMs = Math.max(1, TimeUnit.NANOSECONDS.toMillis(remaining));
			Timeout poolLimit = defaults.getConnectionRequestTimeout();
			if (poolLimit == null || poolLimit.isDisabled() || poolLimit.toMilliseconds() > remainingMs) {
				poolLimit = Timeout.ofMilliseconds(remainingMs);
			}
			var context = HttpClientContext.create();
			context.setRequestConfig(RequestConfig.copy(defaults)
				.setConnectionRequestTimeout(poolLimit)
				.setConnectTimeout(phaseTimeout(binding.connectTimeout(), remainingMs))
				.setResponseTimeout(phaseTimeout(binding.readTimeout(), remainingMs))
				.setHardCancellationEnabled(true)
				.build());
			return context;
		}

		private static Timeout phaseTimeout(Duration phase, long remainingMs) {
			return Timeout.ofMilliseconds(Math.max(1, Math.min(remainingMs, phase.toMillis())));
		}

	}

}
