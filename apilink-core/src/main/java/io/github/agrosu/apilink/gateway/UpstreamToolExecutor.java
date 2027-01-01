package io.github.agrosu.apilink.gateway;

import java.util.Objects;

import io.github.agrosu.apilink.connector.openapi.OpenApiConnector;
import io.github.agrosu.apilink.connector.openapi.OpenApiOperationSpec;
import io.github.agrosu.apilink.http.ResponseTooLargeException;
import io.github.agrosu.apilink.http.SsrfBlockedException;
import io.github.agrosu.apilink.spi.ActionType;
import io.github.agrosu.apilink.spi.ApiLinkException;
import io.github.agrosu.apilink.spi.CredentialProvider;
import io.github.agrosu.apilink.spi.OwnerServiceKey;
import io.github.agrosu.apilink.spi.ToolCall;
import io.github.agrosu.apilink.spi.ToolExecutionOutput;
import org.springframework.stereotype.Component;
import org.springframework.web.client.ResourceAccessException;

@Component
public class UpstreamToolExecutor {

	private final OpenApiConnector openApiConnector;

	private final CredentialProvider credentialProvider;

	public UpstreamToolExecutor(OpenApiConnector openApiConnector, CredentialProvider credentialProvider) {
		this.openApiConnector = Objects.requireNonNull(openApiConnector, "openApiConnector must not be null");
		this.credentialProvider = Objects.requireNonNull(credentialProvider, "credentialProvider must not be null");
	}

	public UpstreamOutcome execute(ToolCall call, OpenApiOperationSpec spec, OwnerServiceKey key) {
		CredentialProvider.ResolvedCredential credential;
		try {
			credential = credentialProvider.resolve(key);
		}
		catch (ApiLinkException ex) {
			return new UpstreamOutcome.CallDenied(InvocationResult.Denied.fromException(ex));
		}
		catch (RuntimeException ex) {
			return new UpstreamOutcome.CallDenied(new InvocationResult.Denied(ApiLinkException.ErrorCode.UPSTREAM_ERROR,
					"Failed to resolve upstream credentials", true, null));
		}

		long upstreamStartNanos = System.nanoTime();
		return invokeConnector(call, spec, key, credential, upstreamStartNanos);
	}

	private UpstreamOutcome invokeConnector(ToolCall call, OpenApiOperationSpec spec, OwnerServiceKey key,
			CredentialProvider.ResolvedCredential credential, long upstreamStartNanos) {
		try {
			ToolExecutionOutput output = openApiConnector.execute(call, credential);
			if (shouldRetryUnauthorizedRead(output, spec, credential)) {
				CredentialProvider.ResolvedCredential refreshed = credentialProvider.forceRefreshIfVersionMatches(key,
						credential.tokenVersion().getAsLong());
				output = openApiConnector.execute(call, refreshed);
			}
			return new UpstreamOutcome.Succeeded(output, elapsedMs(upstreamStartNanos));
		}
		catch (ApiLinkException ex) {
			return new UpstreamOutcome.CallDenied(InvocationResult.Denied.fromException(ex));
		}
		catch (ResponseTooLargeException ex) {
			return responseTooLargeOutcome(upstreamStartNanos);
		}
		catch (SsrfBlockedException ex) {
			return ssrfBlockedOutcome();
		}
		catch (ResourceAccessException ex) {
			return classifyResourceAccessFailure(ex, upstreamStartNanos);
		}
		catch (RuntimeException ex) {
			return new UpstreamOutcome.TransportFailed(
					new InvocationResult.Denied(ApiLinkException.ErrorCode.UPSTREAM_ERROR,
							"Upstream invocation failed unexpectedly", true, null),
					elapsedMs(upstreamStartNanos));
		}
	}

	private UpstreamOutcome classifyResourceAccessFailure(ResourceAccessException ex, long upstreamStartNanos) {
		if (containsCause(ex, SsrfBlockedException.class)) {
			return ssrfBlockedOutcome();
		}
		if (containsCause(ex, ResponseTooLargeException.class)) {
			return responseTooLargeOutcome(upstreamStartNanos);
		}
		return new UpstreamOutcome.TransportFailed(
				new InvocationResult.Denied(ApiLinkException.ErrorCode.UPSTREAM_ERROR,
						"Upstream request failed due to network error or timeout", true, null),
				elapsedMs(upstreamStartNanos));
	}

	private static UpstreamOutcome ssrfBlockedOutcome() {
		return new UpstreamOutcome.CallDenied(new InvocationResult.Denied(ApiLinkException.ErrorCode.UPSTREAM_ERROR,
				"Outbound request blocked by network security policy", false, null));
	}

	private static UpstreamOutcome responseTooLargeOutcome(long upstreamStartNanos) {
		return new UpstreamOutcome.TransportFailed(
				new InvocationResult.Denied(ApiLinkException.ErrorCode.RESPONSE_TOO_LARGE,
						"Upstream response exceeded maximum read size limit", false, null),
				elapsedMs(upstreamStartNanos));
	}

	private static boolean shouldRetryUnauthorizedRead(ToolExecutionOutput output, OpenApiOperationSpec spec,
			CredentialProvider.ResolvedCredential credential) {
		return output.statusCode() == 401 && spec.actionType() == ActionType.READ
				&& credential.tokenVersion().isPresent();
	}

	private static boolean containsCause(Throwable ex, Class<? extends Throwable> target) {
		Throwable cursor = ex;
		while (cursor != null) {
			if (target.isInstance(cursor)) {
				return true;
			}
			cursor = cursor.getCause();
		}
		return false;
	}

	private static long elapsedMs(long startNanos) {
		return Math.max(0L, (System.nanoTime() - startNanos) / 1_000_000L);
	}

	public sealed interface UpstreamOutcome
			permits UpstreamOutcome.Succeeded, UpstreamOutcome.CallDenied, UpstreamOutcome.TransportFailed {

		record Succeeded(ToolExecutionOutput output, long upstreamMs) implements UpstreamOutcome {
		}

		record CallDenied(InvocationResult.Denied denied) implements UpstreamOutcome {
		}

		record TransportFailed(InvocationResult.Denied denied, long upstreamMs) implements UpstreamOutcome {
		}

	}

}
