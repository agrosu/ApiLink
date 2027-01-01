package io.github.agrosu.apilink.server.oauth;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Clock;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import io.github.agrosu.apilink.config.ApiLinkProperties;
import io.github.agrosu.apilink.gateway.AuditLogger;
import io.github.agrosu.apilink.oauth.OAuth2TokenClient;
import io.github.agrosu.apilink.oauth.OAuth2TokenCoordinator;
import io.github.agrosu.apilink.spi.TokenCipher;
import io.github.agrosu.apilink.spi.TokenVault;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseCookie;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@ConditionalOnProperty(prefix = "apilink.oauth", name = "enabled", havingValue = "true")
public class OAuth2SetupController {

	public static final String BINDING_COOKIE_NAME = "apilink_oauth_bind";

	public static final int KEY_ROTATION_BATCH_SIZE = OAuth2KeyRotationService.KEY_ROTATION_BATCH_SIZE;

	private static final String SUCCESS_HTML = """
			<!doctype html>
			<html lang="en"><head><meta charset="utf-8"><title>ApiLink OAuth Connected</title></head>
			<body><h1>Authorization Complete</h1><p>The service has been linked to ApiLink. You may close this tab.</p></body>
			</html>
			""";

	private static final String ERROR_HTML = """
			<!doctype html>
			<html lang="en"><head><meta charset="utf-8"><title>ApiLink OAuth Error</title></head>
			<body><h1>Authorization Failed</h1><p>The authorization request could not be completed. Please start a new link flow from the admin endpoint.</p></body>
			</html>
			""";

	private final OAuth2AdminService adminService;

	private final OAuth2BrowserFlowService browserFlowService;

	private final OAuth2CookiePolicy cookiePolicy;

	@Autowired
	public OAuth2SetupController(OAuth2AdminService adminService, OAuth2BrowserFlowService browserFlowService,
			OAuth2CookiePolicy cookiePolicy) {
		this.adminService = Objects.requireNonNull(adminService, "adminService must not be null");
		this.browserFlowService = Objects.requireNonNull(browserFlowService, "browserFlowService must not be null");
		this.cookiePolicy = Objects.requireNonNull(cookiePolicy, "cookiePolicy must not be null");
	}

	OAuth2SetupController(ApiLinkProperties properties, TokenVault tokenVault, TokenCipher tokenCipher,
			OAuth2TokenClient tokenClient, OAuth2TokenCoordinator tokenCoordinator, AuditLogger auditLogger,
			boolean localOnlyProfile, SecureRandom secureRandom, Clock clock) {
		this(new OAuth2AdminService(properties, tokenVault, tokenCoordinator,
				new OAuth2KeyRotationService(tokenVault, tokenCipher, tokenCoordinator, clock), auditLogger),
				new OAuth2BrowserFlowService(properties,
						new OAuth2PendingFlowStore(tokenVault, tokenCipher, tokenCoordinator, clock), tokenClient,
						auditLogger, secureRandom, clock),
				new OAuth2CookiePolicy(properties, !localOnlyProfile));
	}

	@GetMapping("/admin/oauth/status")
	public ResponseEntity<OAuthStatusResponse> getOAuthStatus(HttpServletRequest request) {
		String correlationId = resolveRequestCorrelationId(request);
		return ResponseEntity.ok().headers(noStoreHeaders(correlationId)).body(adminService.getOAuthStatus());
	}

	@DeleteMapping("/admin/oauth/{serviceId}")
	public ResponseEntity<Map<String, Object>> unlinkOAuthService(@PathVariable String serviceId,
			HttpServletRequest request) {
		String correlationId = resolveRequestCorrelationId(request);
		return switch (adminService.unlinkService(serviceId, correlationId)) {
			case OAuth2AdminService.UnlinkOutcome.UnknownService unknown -> ResponseEntity.status(HttpStatus.NOT_FOUND)
				.headers(noStoreHeaders(correlationId))
				.body(Map.of("error", "Unknown service: " + unknown.serviceId()));
			case OAuth2AdminService.UnlinkOutcome.NotAuthCodeService ignored ->
				ResponseEntity.status(HttpStatus.BAD_REQUEST)
					.headers(noStoreHeaders(correlationId))
					.body(Map.of("error", "Service is not configured for oauth2-authorization-code"));
			case OAuth2AdminService.UnlinkOutcome.LockBusy ignored -> {
				HttpHeaders headers = noStoreHeaders(correlationId);
				headers.set(HttpHeaders.RETRY_AFTER, "5");
				yield ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE)
					.headers(headers)
					.body(Map.of("error", "OAuth token lock busy; retry shortly"));
			}
			case OAuth2AdminService.UnlinkOutcome.Unlinked unlinked -> {
				Map<String, Object> body = new LinkedHashMap<>();
				body.put("serviceId", unlinked.serviceId());
				body.put("ownerId", unlinked.ownerId());
				body.put("unlinked", unlinked.tokensDeleted() > 0 || unlinked.pendingFlowsDeleted() > 0);
				body.put("tokensDeleted", unlinked.tokensDeleted());
				body.put("pendingFlowsDeleted", unlinked.pendingFlowsDeleted());
				body.put("upstreamRevoked", false);
				yield ResponseEntity.ok().headers(noStoreHeaders(correlationId)).body(body);
			}
		};
	}

	@PostMapping("/admin/oauth/rotate-keys")
	public ResponseEntity<Map<String, Object>> rotateEncryptionKeys(HttpServletRequest request) {
		String correlationId = resolveRequestCorrelationId(request);
		OAuth2AdminService.KeyRotationReport report = adminService.rotateEncryptionKeys(correlationId);
		return ResponseEntity.ok()
			.headers(noStoreHeaders(correlationId))
			.body(Map.of("activeKeyId", report.activeKeyId(), "rotatedCount", report.rotatedCount(), "skippedCount",
					report.skippedCount(), "failedCount", report.failedCount()));
	}

	@PostMapping("/admin/oauth/{serviceId}/start")
	public ResponseEntity<Map<String, Object>> startOAuthLink(@PathVariable String serviceId,
			HttpServletRequest request) {
		String correlationId = resolveRequestCorrelationId(request);
		return switch (browserFlowService.startLink(serviceId, correlationId)) {
			case OAuth2BrowserFlowService.StartLinkOutcome.UnknownService unknown ->
				ResponseEntity.status(HttpStatus.NOT_FOUND)
					.headers(noStoreHeaders(correlationId))
					.body(Map.of("error", "Unknown service: " + unknown.serviceId()));
			case OAuth2BrowserFlowService.StartLinkOutcome.NotAuthCodeService ignored ->
				ResponseEntity.status(HttpStatus.BAD_REQUEST)
					.headers(noStoreHeaders(correlationId))
					.body(Map.of("error", "Service is not configured for oauth2-authorization-code"));
			case OAuth2BrowserFlowService.StartLinkOutcome.Started started -> ResponseEntity.ok()
				.headers(noStoreHeaders(correlationId))
				.body(Map.of("launchUrl", started.launchUrl(), "expiresAt", started.expiresAt().toString()));
		};
	}

	@GetMapping("/oauth/launch/{ticket}")
	public ResponseEntity<String> launchOAuthFlow(@PathVariable String ticket) {
		return switch (browserFlowService.launchFlow(ticket)) {
			case OAuth2BrowserFlowService.LaunchOutcome.Forbidden ignored -> forbiddenHtml();
			case OAuth2BrowserFlowService.LaunchOutcome.Redirect redirect -> {
				ResponseCookie cookie = cookiePolicy.createBindingCookie(redirect.serviceId(), redirect.browserNonce());
				HttpHeaders headers = noStoreHeaders();
				headers.setLocation(redirect.authorizeUri());
				headers.add(HttpHeaders.SET_COOKIE, cookie.toString());
				yield new ResponseEntity<>(headers, HttpStatus.FOUND);
			}
		};
	}

	@GetMapping("/oauth/{serviceId}/callback")
	public ResponseEntity<String> handleOAuthCallback(@PathVariable String serviceId,
			@RequestParam(name = "code", required = false) String code,
			@RequestParam(name = "state", required = false) String state,
			@RequestParam(name = "error", required = false) String error, HttpServletRequest request) {
		String cookieNonce = extractBindingCookie(request);
		return switch (browserFlowService.handleCallback(serviceId, code, state, error, cookieNonce)) {
			case OAuth2BrowserFlowService.CallbackOutcome.Forbidden ignored -> forbiddenHtml();
			case OAuth2BrowserFlowService.CallbackOutcome.ProviderError providerError ->
				htmlResponse(HttpStatus.BAD_REQUEST, ERROR_HTML,
						providerError.clearCookie() ? cookiePolicy.clearBindingCookie(serviceId) : null);
			case OAuth2BrowserFlowService.CallbackOutcome.ExchangeFailed ignored ->
				htmlResponse(HttpStatus.BAD_GATEWAY, ERROR_HTML, cookiePolicy.clearBindingCookie(serviceId));
			case OAuth2BrowserFlowService.CallbackOutcome.LockBusy ignored ->
				htmlResponse(HttpStatus.SERVICE_UNAVAILABLE, ERROR_HTML, cookiePolicy.clearBindingCookie(serviceId));
			case OAuth2BrowserFlowService.CallbackOutcome.Completed ignored ->
				htmlResponse(HttpStatus.OK, SUCCESS_HTML, cookiePolicy.clearBindingCookie(serviceId));
		};
	}

	static String sha256Hex(String value) {
		return OAuth2CryptoSupport.sha256Hex(value);
	}

	static String pkceS256Challenge(String verifier) {
		return OAuth2CryptoSupport.pkceS256Challenge(verifier);
	}

	private static String resolveRequestCorrelationId(HttpServletRequest request) {
		return AuditLogger.resolveCorrelationId(request == null ? null : request.getHeader("X-Correlation-Id"));
	}

	private static String extractBindingCookie(HttpServletRequest request) {
		Cookie[] cookies = request.getCookies();
		if (cookies == null) {
			return null;
		}
		for (Cookie cookie : cookies) {
			if (BINDING_COOKIE_NAME.equals(cookie.getName())) {
				return cookie.getValue();
			}
		}
		return null;
	}

	private static ResponseEntity<String> htmlResponse(HttpStatus status, String html, ResponseCookie cookie) {
		HttpHeaders headers = noStoreHtmlHeaders();
		if (cookie != null) {
			headers.add(HttpHeaders.SET_COOKIE, cookie.toString());
		}
		return ResponseEntity.status(status).headers(headers).body(html);
	}

	private static HttpHeaders noStoreHeaders() {
		HttpHeaders headers = new HttpHeaders();
		headers.set(HttpHeaders.CACHE_CONTROL, "no-store");
		headers.set("Referrer-Policy", "no-referrer");
		return headers;
	}

	private static HttpHeaders noStoreHeaders(String correlationId) {
		HttpHeaders headers = noStoreHeaders();
		if (correlationId != null && !correlationId.isBlank()) {
			headers.set("X-Correlation-Id", correlationId);
		}
		return headers;
	}

	private static HttpHeaders noStoreHtmlHeaders() {
		HttpHeaders headers = noStoreHeaders();
		headers.setContentType(new MediaType(MediaType.TEXT_HTML, StandardCharsets.UTF_8));
		return headers;
	}

	private static ResponseEntity<String> forbiddenHtml() {
		return ResponseEntity.status(HttpStatus.FORBIDDEN).headers(noStoreHtmlHeaders()).body(ERROR_HTML);
	}

	public record OAuthStatusResponse(String ownerId, String activeKeyId, List<OAuthServiceStatus> services) {
		public OAuthStatusResponse {
			services = services == null ? List.of() : List.copyOf(services);
		}
	}

	public record OAuthServiceStatus(String serviceId, String status, String keyId, boolean needsKeyRotation,
			boolean hasRefreshToken, String tokenType, String scopes, String accessTokenExpiresAt,
			String refreshTokenExpiresAt, String lastErrorCode, Long version, String updatedAt, String lastRefreshedAt,
			Integer consecutiveRefreshFailures) {

		public OAuthServiceStatus(String serviceId, String status, String keyId, boolean needsKeyRotation,
				boolean hasRefreshToken, String tokenType, String scopes, String accessTokenExpiresAt,
				String refreshTokenExpiresAt, String lastErrorCode, Long version, String updatedAt) {
			this(serviceId, status, keyId, needsKeyRotation, hasRefreshToken, tokenType, scopes, accessTokenExpiresAt,
					refreshTokenExpiresAt, lastErrorCode, version, updatedAt, null, null);
		}
	}

}
