package io.github.agrosu.apilink.spi;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalLong;
import java.util.function.Function;

import io.github.agrosu.apilink.connector.openapi.OpenApiOperationSpec;
import io.github.agrosu.apilink.connector.openapi.OpenApiParameterSpec;
import io.github.agrosu.apilink.gateway.InvocationResult;
import io.github.agrosu.apilink.gateway.JsonTruncator;
import io.github.agrosu.apilink.http.ResponseTooLargeException;
import io.github.agrosu.apilink.http.SsrfBlockedException;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.node.JsonNodeFactory;

class SpiRecordsAndExceptionsTest {

	@Test
	void pendingFlowRecordDefensivelyCopiesVerifierBytesAndRedactsInToString() {
		byte[] iv = { 1, 2, 3 };
		byte[] ct = { 4, 5, 6 };
		Instant now = Instant.parse("2026-12-18T12:00:00Z");

		PendingFlowRecord withPkce = new PendingFlowRecord("st", "tk", "default", "shop", "v1", iv, ct, "bb", now,
				now.plusSeconds(300), now);
		iv[0] = 9;
		ct[0] = 9;

		assertThat(withPkce.hasPkceVerifier()).isTrue();
		assertThat(withPkce.pkceVerifierIv()).containsExactly(1, 2, 3);
		assertThat(withPkce.pkceVerifierCt()).containsExactly(4, 5, 6);
		assertThat(withPkce.toString()).contains("hasPkceVerifier=true").doesNotContain("st");

		PendingFlowRecord withoutPkce = new PendingFlowRecord(null, "tk", "default", "shop", "v1", null, null, null,
				null, now.plusSeconds(300), now);
		assertThat(withoutPkce.hasPkceVerifier()).isFalse();
		assertThat(withoutPkce.pkceVerifierIv()).isNull();
		assertThat(withoutPkce.pkceVerifierCt()).isNull();
	}

	@Test
	void tokenCipherAadHelpersAndTokenVaultDefaultMethodWorkAsExpected() {
		assertThat(TokenCipher.accessTokenAad("o", "s")).isEqualTo("o|s|access_token");
		assertThat(TokenCipher.refreshTokenAad("o", "s")).isEqualTo("o|s|refresh_token");
		assertThat(TokenCipher.pkceVerifierAad("o", "s", "h")).isEqualTo("o|s|pkce_verifier|h");

		TokenVault.DeleteResult del = new TokenVault.DeleteResult(2, 1);
		assertThat(del.tokensDeleted()).isEqualTo(2);
		assertThat(del.pendingFlowsDeleted()).isEqualTo(1);

		String[] captured = new String[2];
		TokenVault stub = new TokenVault() {
			@Override
			public Optional<OAuthTokenRecord> findToken(OwnerServiceKey key) {
				return Optional.empty();
			}

			@Override
			public List<OAuthTokenStatusRecord> findAllTokenStatusesByOwner(String ownerId) {
				return List.of();
			}

			@Override
			public Optional<OAuthTokenStatusRecord> findTokenStatus(OwnerServiceKey key) {
				return Optional.empty();
			}

			@Override
			public List<OAuthTokenStatusRecord> findRefreshCandidates() {
				return List.of();
			}

			@Override
			public boolean tryClaimRefreshLease(OwnerServiceKey key, long expectedVersion, String leaseOwner,
					long leaseSeconds, boolean honorBackoff) {
				return false;
			}

			@Override
			public boolean releaseRefreshLease(OwnerServiceKey key, String leaseOwner, String errorCode,
					long backoffSeconds) {
				return false;
			}

			@Override
			public DeleteResult deleteTokenAndPendingFlows(OwnerServiceKey key) {
				return del;
			}

			@Override
			public boolean saveRefreshedToken(OAuthTokenRecord updated, long expectedVersion, String leaseOwner) {
				return false;
			}

			@Override
			public boolean markReauthRequired(OwnerServiceKey key, String errorCode, long expectedVersion) {
				return false;
			}

			@Override
			public void upsertInitialToken(OAuthTokenRecord record) {
			}

			@Override
			public void insertPendingFlow(PendingFlowRecord record) {
			}

			@Override
			public Optional<PendingFlowRecord> consumeLaunchTicket(String launchTicketHash,
					Function<PendingFlowRecord, PendingFlowRecord> browserSessionBinder) {
				return Optional.empty();
			}

			@Override
			public Optional<PendingFlowRecord> consumePendingState(String stateHash, String serviceId,
					String browserBindingHash) {
				return Optional.empty();
			}

			@Override
			public List<OAuthTokenRecord> findTokensNotUsingKey(String activeKeyId, String afterOwnerId,
					String afterServiceId, int limit) {
				captured[0] = afterOwnerId;
				captured[1] = afterServiceId;
				return List.of();
			}

			@Override
			public boolean reencryptToken(OAuthTokenRecord updated, long expectedVersion, String expectedKeyId) {
				return false;
			}

			@Override
			public boolean deletePendingStateIfPresent(String stateHash, String serviceId, String browserBindingHash) {
				return false;
			}
		};
		assertThat(stub.findTokensNotUsingKey("v2", 10)).isEmpty();
		assertThat(captured).containsExactly("", "");
	}

	@Test
	void validatesSpiRecordsAndExceptionConstructors() {
		assertThatThrownBy(() -> new OwnerServiceKey(" ", "shop")).isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(() -> new OwnerServiceKey("default", "")).isInstanceOf(IllegalArgumentException.class);

		assertThatThrownBy(() -> new ExecutionContext("", "MCP", "a", "c", "m", "r"))
			.isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(() -> new ExecutionContext("d", "", "a", "c", "m", "r"))
			.isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(() -> new ExecutionContext("d", "MCP", "", "c", "m", "r"))
			.isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(() -> new ExecutionContext("d", "MCP", "a", "c", "m", ""))
			.isInstanceOf(IllegalArgumentException.class);

		assertThatThrownBy(() -> new ToolDefinition("", "s", null, ActionType.READ, null))
			.isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(() -> new ToolDefinition("t", "", null, ActionType.READ, null))
			.isInstanceOf(IllegalArgumentException.class);
		assertThat(new ToolDefinition("t", "s", null, ActionType.READ, null).inputJsonSchema()).isEmpty();

		ExecutionContext ctx = new ExecutionContext("d", "MCP", "a", "c", "m", "r");
		assertThatThrownBy(() -> new ToolCall("", "s", null, ctx)).isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(() -> new ToolCall("t", "", null, ctx)).isInstanceOf(IllegalArgumentException.class);
		assertThat(new ToolCall("t", "s", null, ctx).toString()).contains("argumentKeys=[]");

		ToolExecutionOutput out = new ToolExecutionOutput(200, null, "application/json", "id", null);
		assertThat(out.rawBodyBytes()).isEmpty();
		assertThat(out.retryAfterSeconds()).isEmpty();
		assertThat(out.toString()).contains("rawBodyBytes=0B");

		assertThatThrownBy(() -> new CredentialProvider.ResolvedCredential("", "v", null))
			.isInstanceOf(IllegalArgumentException.class);
		assertThat(
				new CredentialProvider.ResolvedCredential("Authorization", "secret", OptionalLong.empty()).toString())
			.doesNotContain("secret");

		assertThat(RateLimiter.RateLimitDecision.deny(-1).retryAfterSeconds()).isEqualTo(1L);
		assertThatThrownBy(() -> new RateLimiter.RateLimitDecision(false, -1L))
			.isInstanceOf(IllegalArgumentException.class);

		assertThatThrownBy(() -> new TokenCipher.EncryptedPayload("", new byte[] { 1 }, new byte[] { 1 }))
			.isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(() -> new TokenCipher.EncryptedPayload("k", new byte[0], new byte[] { 1 }))
			.isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(() -> new TokenCipher.EncryptedPayload("k", new byte[] { 1 }, new byte[0]))
			.isInstanceOf(IllegalArgumentException.class);

		Instant now = Instant.parse("2026-12-18T12:00:00Z");
		OAuthTokenStatusRecord status = new OAuthTokenStatusRecord("d", "s", OAuthTokenRecord.Status.ACTIVE, "v1",
				false, null, "scope", now, null, null, 0L, now);
		assertThat(status.tokenType()).isEqualTo("Bearer");

		OpenApiParameterSpec qParam = new OpenApiParameterSpec("q", "QUERY", false, null);
		assertThat(qParam.style()).isEqualTo("form");
		assertThat(qParam.explode()).isTrue();
		assertThatThrownBy(() -> new OpenApiParameterSpec("", "query", false, null))
			.isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(() -> new OpenApiParameterSpec("q", "", false, null))
			.isInstanceOf(IllegalArgumentException.class);

		OpenApiOperationSpec op = new OpenApiOperationSpec("t", "s", null, "get", "/x", ActionType.READ, null, null,
				false, null);
		assertThat(op.httpMethod()).isEqualTo("GET");
		assertThatThrownBy(
				() -> new OpenApiOperationSpec("", "s", "", "GET", "/x", ActionType.READ, null, null, false, null))
			.isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(
				() -> new OpenApiOperationSpec("t", "", "", "GET", "/x", ActionType.READ, null, null, false, null))
			.isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(
				() -> new OpenApiOperationSpec("t", "s", "", "", "/x", ActionType.READ, null, null, false, null))
			.isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(
				() -> new OpenApiOperationSpec("t", "s", "", "GET", "", ActionType.READ, null, null, false, null))
			.isInstanceOf(IllegalArgumentException.class);

		assertThatThrownBy(() -> new InvocationResult.Completed("{}", false, -1))
			.isInstanceOf(IllegalArgumentException.class);
		assertThat(new InvocationResult.Denied(ApiLinkException.ErrorCode.UPSTREAM_ERROR, null, false, null).message())
			.isEqualTo("UPSTREAM_ERROR");

		JsonTruncator.TruncationOutcome trunc = new JsonTruncator.TruncationOutcome(
				JsonNodeFactory.instance.objectNode(), false, 0, 0);
		assertThat(trunc.sourceField()).isNull();

		SsrfBlockedException ssrf = new SsrfBlockedException("blocked", new RuntimeException("cause"));
		assertThat(ssrf.getCause()).isNotNull();
		assertThat(new ResponseTooLargeException("big", 512).maxBytes()).isEqualTo(512);
	}

}
