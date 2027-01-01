package io.github.agrosu.apilink.server.oauth;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import io.github.agrosu.apilink.config.ApiLinkProperties;
import io.github.agrosu.apilink.gateway.AuditLogger;
import io.github.agrosu.apilink.oauth.OAuth2TokenClient;
import io.github.agrosu.apilink.spi.OwnerServiceKey;
import io.github.agrosu.apilink.spi.PendingFlowRecord;
import io.github.agrosu.apilink.spi.TokenCipher;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Service;
import org.springframework.web.util.UriComponentsBuilder;

@Service
@ConditionalOnProperty(prefix = "apilink.oauth", name = "enabled", havingValue = "true")
public class OAuth2BrowserFlowService {

	private static final Set<String> RESERVED_AUTHORIZE_PARAMS = Set.of("response_type", "client_id", "redirect_uri",
			"state", "scope", "code_challenge", "code_challenge_method");

	private final ApiLinkProperties properties;

	private final OAuth2PendingFlowStore pendingFlowStore;

	private final OAuth2TokenClient tokenClient;

	private final AuditLogger auditLogger;

	private final SecureRandom secureRandom;

	private final Clock clock;

	@Autowired
	public OAuth2BrowserFlowService(ApiLinkProperties properties, OAuth2PendingFlowStore pendingFlowStore,
			OAuth2TokenClient tokenClient, AuditLogger auditLogger) {
		this(properties, pendingFlowStore, tokenClient, auditLogger, new SecureRandom(), Clock.systemUTC());
	}

	OAuth2BrowserFlowService(ApiLinkProperties properties, OAuth2PendingFlowStore pendingFlowStore,
			OAuth2TokenClient tokenClient, AuditLogger auditLogger, SecureRandom secureRandom, Clock clock) {
		this.properties = Objects.requireNonNull(properties, "properties must not be null");
		this.pendingFlowStore = Objects.requireNonNull(pendingFlowStore, "pendingFlowStore must not be null");
		this.tokenClient = Objects.requireNonNull(tokenClient, "tokenClient must not be null");
		this.auditLogger = Objects.requireNonNull(auditLogger, "auditLogger must not be null");
		this.secureRandom = Objects.requireNonNull(secureRandom, "secureRandom must not be null");
		this.clock = Objects.requireNonNull(clock, "clock must not be null");
	}

	public StartLinkOutcome startLink(String serviceId, String correlationId) {
		ApiLinkProperties.ServiceConfig service = properties.services().get(serviceId);
		if (service == null) {
			return new StartLinkOutcome.UnknownService(serviceId);
		}
		if (service.auth() == null || !service.auth().isOAuth2AuthorizationCode()) {
			return new StartLinkOutcome.NotAuthCodeService();
		}

		String launchTicket = OAuth2CryptoSupport.generateRandomBase64Url(secureRandom);
		String launchTicketHash = OAuth2CryptoSupport.sha256Hex(launchTicket);
		Instant now = clock.instant();
		Instant expiresAt = now.plusSeconds(properties.oauth().stateTtlSeconds());

		PendingFlowRecord pending = new PendingFlowRecord(null, launchTicketHash, OwnerServiceKey.DEFAULT_OWNER_ID,
				serviceId, properties.oauth().activeKeyId(), null, null, null, null, expiresAt, now);
		pendingFlowStore.insertPendingFlow(pending);
		auditLogger.logOAuthLinkStarted(OwnerServiceKey.DEFAULT_OWNER_ID, serviceId, correlationId);

		String launchUrl = trimTrailingSlash(properties.oauth().publicBaseUrl()) + "/oauth/launch/" + launchTicket;
		return new StartLinkOutcome.Started(launchUrl, expiresAt);
	}

	public LaunchOutcome launchFlow(String ticket) {
		if (ticket == null || ticket.isBlank()) {
			return new LaunchOutcome.Forbidden();
		}

		String launchTicketHash = OAuth2CryptoSupport.sha256Hex(ticket);
		String state = OAuth2CryptoSupport.generateRandomBase64Url(secureRandom);
		String stateHash = OAuth2CryptoSupport.sha256Hex(state);
		String browserNonce = OAuth2CryptoSupport.generateRandomBase64Url(secureRandom);
		String browserBindingHash = OAuth2CryptoSupport.sha256Hex(browserNonce);
		String activeKeyId = properties.oauth().activeKeyId();
		String[] generatedCodeVerifier = new String[1];

		Optional<PendingFlowRecord> maybeFlow = pendingFlowStore.consumeLaunchTicket(launchTicketHash,
				claimed -> bindBrowserSession(claimed, stateHash, browserBindingHash, activeKeyId,
						generatedCodeVerifier));
		if (maybeFlow.isEmpty()) {
			return new LaunchOutcome.Forbidden();
		}

		PendingFlowRecord flow = maybeFlow.get();
		ApiLinkProperties.ServiceConfig service = properties.services().get(flow.serviceId());
		if (service == null || service.auth() == null || !service.auth().isOAuth2AuthorizationCode()) {
			return new LaunchOutcome.Forbidden();
		}

		URI location = buildAuthorizeUri(service.auth(), flow.serviceId(), state, generatedCodeVerifier[0]);
		return new LaunchOutcome.Redirect(location, flow.serviceId(), browserNonce);
	}

	public CallbackOutcome handleCallback(String serviceId, String code, String state, String error,
			String cookieNonce) {
		ApiLinkProperties.ServiceConfig service = properties.services().get(serviceId);
		if (service == null || service.auth() == null || !service.auth().isOAuth2AuthorizationCode()) {
			return new CallbackOutcome.Forbidden();
		}

		String correlationId = UUID.randomUUID().toString();
		if (error != null && !error.isBlank()) {
			return handleProviderCallbackError(serviceId, state, error, cookieNonce, correlationId);
		}
		if (isBlank(code) || isBlank(state) || isBlank(cookieNonce)) {
			auditLogger.logOAuthLinkFailed(OwnerServiceKey.DEFAULT_OWNER_ID, serviceId, "missing_callback_binding",
					correlationId);
			return new CallbackOutcome.Forbidden();
		}

		Optional<PendingFlowRecord> maybeFlow = pendingFlowStore.consumePendingState(
				OAuth2CryptoSupport.sha256Hex(state), serviceId, OAuth2CryptoSupport.sha256Hex(cookieNonce));
		if (maybeFlow.isEmpty()) {
			auditLogger.logOAuthLinkFailed(OwnerServiceKey.DEFAULT_OWNER_ID, serviceId, "invalid_or_replayed_state",
					correlationId);
			return new CallbackOutcome.Forbidden();
		}

		return exchangeAndPersistToken(serviceId, code, maybeFlow.get(), correlationId);
	}

	private PendingFlowRecord bindBrowserSession(PendingFlowRecord claimed, String stateHash, String browserBindingHash,
			String activeKeyId, String[] generatedCodeVerifier) {
		ApiLinkProperties.ServiceConfig service = properties.services().get(claimed.serviceId());
		boolean pkceEnabled = service == null || service.auth() == null || service.auth().effectivePkceEnabled();

		byte[] pkceIv = null;
		byte[] pkceCt = null;
		if (pkceEnabled) {
			String verifier = OAuth2CryptoSupport.generateRandomBase64Url(secureRandom);
			generatedCodeVerifier[0] = verifier;
			TokenCipher.EncryptedPayload encryptedVerifier = pendingFlowStore.encryptPkceVerifier(activeKeyId,
					claimed.ownerId(), claimed.serviceId(), stateHash, verifier);
			pkceIv = encryptedVerifier.iv();
			pkceCt = encryptedVerifier.ciphertext();
		}

		return new PendingFlowRecord(stateHash, claimed.launchTicketHash(), claimed.ownerId(), claimed.serviceId(),
				activeKeyId, pkceIv, pkceCt, browserBindingHash, claimed.launchConsumedAt(), claimed.expiresAt(),
				claimed.createdAt());
	}

	private CallbackOutcome handleProviderCallbackError(String serviceId, String state, String error,
			String cookieNonce, String correlationId) {
		boolean deleted = false;
		if (!isBlank(state) && !isBlank(cookieNonce)) {
			deleted = pendingFlowStore.deletePendingStateIfPresent(OAuth2CryptoSupport.sha256Hex(state), serviceId,
					OAuth2CryptoSupport.sha256Hex(cookieNonce));
		}
		auditLogger.logOAuthLinkFailed(OwnerServiceKey.DEFAULT_OWNER_ID, serviceId, sanitizeErrorCode(error),
				correlationId);
		return new CallbackOutcome.ProviderError(deleted);
	}

	private CallbackOutcome exchangeAndPersistToken(String serviceId, String code, PendingFlowRecord flow,
			String correlationId) {
		String codeVerifier = pendingFlowStore.decryptPkceVerifier(flow);
		OAuth2TokenClient.TokenResponse tokenResponse;
		try {
			tokenResponse = tokenClient.exchangeAuthorizationCode(serviceId, code, callbackUrl(serviceId),
					codeVerifier);
		}
		catch (OAuth2TokenClient.TokenExchangeException ex) {
			auditLogger.logOAuthLinkFailed(flow.ownerId(), serviceId, ex.errorCode(), correlationId);
			return new CallbackOutcome.ExchangeFailed();
		}

		boolean stored = pendingFlowStore.encryptAndStoreInitialToken(flow.ownerId(), serviceId,
				properties.oauth().activeKeyId(), tokenResponse);
		if (!stored) {
			auditLogger.logOAuthLinkFailed(flow.ownerId(), serviceId, "token_lock_busy", correlationId);
			return new CallbackOutcome.LockBusy();
		}

		auditLogger.logOAuthLinkCompleted(flow.ownerId(), serviceId, correlationId);
		return new CallbackOutcome.Completed();
	}

	private URI buildAuthorizeUri(ApiLinkProperties.AuthConfig auth, String serviceId, String state,
			String codeVerifier) {
		UriComponentsBuilder authorizeUri = UriComponentsBuilder.fromUriString(auth.authorizeUrl())
			.queryParam("response_type", "code")
			.queryParam("client_id", auth.clientId())
			.queryParam("redirect_uri", callbackUrl(serviceId))
			.queryParam("state", state);

		if (!auth.scopes().isEmpty()) {
			authorizeUri.queryParam("scope", String.join(auth.effectiveScopeDelimiter(), auth.scopes()));
		}
		if (codeVerifier != null) {
			authorizeUri.queryParam("code_challenge", OAuth2CryptoSupport.pkceS256Challenge(codeVerifier));
			authorizeUri.queryParam("code_challenge_method", "S256");
		}
		for (Map.Entry<String, String> extra : auth.extraAuthorizeParams().entrySet()) {
			String key = extra.getKey();
			if (key != null && !RESERVED_AUTHORIZE_PARAMS.contains(key.toLowerCase(Locale.ROOT))
					&& extra.getValue() != null) {
				authorizeUri.queryParam(key, extra.getValue());
			}
		}
		return authorizeUri.encode(StandardCharsets.UTF_8).build().toUri();
	}

	private String callbackUrl(String serviceId) {
		return trimTrailingSlash(properties.oauth().publicBaseUrl()) + "/oauth/" + serviceId + "/callback";
	}

	private static String sanitizeErrorCode(String error) {
		String cleaned = error.replace('\r', ' ').replace('\n', ' ').trim();
		return cleaned.length() > 64 ? cleaned.substring(0, 64) : cleaned;
	}

	private static String trimTrailingSlash(String url) {
		if (url == null) {
			return "";
		}
		String trimmed = url.trim();
		return trimmed.endsWith("/") ? trimmed.substring(0, trimmed.length() - 1) : trimmed;
	}

	private static boolean isBlank(String value) {
		return value == null || value.isBlank();
	}

	public sealed interface StartLinkOutcome
			permits StartLinkOutcome.Started, StartLinkOutcome.UnknownService, StartLinkOutcome.NotAuthCodeService {

		record Started(String launchUrl, Instant expiresAt) implements StartLinkOutcome {
		}

		record UnknownService(String serviceId) implements StartLinkOutcome {
		}

		record NotAuthCodeService() implements StartLinkOutcome {
		}

	}

	public sealed interface LaunchOutcome permits LaunchOutcome.Redirect, LaunchOutcome.Forbidden {

		record Redirect(URI authorizeUri, String serviceId, String browserNonce) implements LaunchOutcome {
		}

		record Forbidden() implements LaunchOutcome {
		}

	}

	public sealed interface CallbackOutcome permits CallbackOutcome.Completed, CallbackOutcome.Forbidden,
			CallbackOutcome.ProviderError, CallbackOutcome.ExchangeFailed, CallbackOutcome.LockBusy {

		record Completed() implements CallbackOutcome {
		}

		record Forbidden() implements CallbackOutcome {
		}

		record ProviderError(boolean clearCookie) implements CallbackOutcome {
		}

		record ExchangeFailed() implements CallbackOutcome {
		}

		record LockBusy() implements CallbackOutcome {
		}

	}

}
