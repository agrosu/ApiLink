package io.github.agrosu.apilink.config;

import java.util.List;
import java.util.Set;

import io.github.agrosu.apilink.http.OutboundHeaderPolicy;

final class AuthConfigValidator {

	private static final Set<String> VALID_CLIENT_AUTH_METHODS = Set.of("client_secret_basic", "client_secret_post",
			"none");

	private static final Set<String> VALID_CLIENT_CREDENTIALS_AUTH_METHODS = Set.of("client_secret_basic",
			"client_secret_post");

	private AuthConfigValidator() {
	}

	static void validate(String prefix, ApiLinkProperties.AuthConfig auth, boolean oauthEnabled, boolean localProfile,
			Set<String> allowedHosts, List<String> violations) {
		if (auth == null || auth.type() == null || auth.type().isBlank()) {
			violations.add(prefix
					+ ".auth.type must be 'oauth2-authorization-code', 'oauth2-client-credentials', or 'static-header'");
			return;
		}

		if (auth.isOAuth2AuthorizationCode()) {
			validateAuthorizationCode(prefix, auth, oauthEnabled, localProfile, allowedHosts, violations);
		}
		else if (auth.isOAuth2ClientCredentials()) {
			validateClientCredentials(prefix, auth, localProfile, allowedHosts, violations);
		}
		else if (auth.isStaticHeader()) {
			validateStaticHeader(prefix, auth, violations);
		}
		else {
			violations.add(prefix + ".auth.type '" + auth.type()
					+ "' is unsupported (expected 'oauth2-authorization-code', 'oauth2-client-credentials', or 'static-header')");
		}
	}

	private static void validateAuthorizationCode(String prefix, ApiLinkProperties.AuthConfig auth,
			boolean oauthEnabled, boolean localProfile, Set<String> allowedHosts, List<String> violations) {
		if (!oauthEnabled) {
			violations.add(prefix + ".auth.type is 'oauth2-authorization-code' but apilink.oauth.enabled is false");
		}
		ApiLinkConfigValidator.validateAbsoluteUrl(prefix + ".auth.authorize-url", auth.authorizeUrl(), localProfile,
				allowedHosts, false, violations);
		ApiLinkConfigValidator.validateAbsoluteUrl(prefix + ".auth.token-url", auth.tokenUrl(), localProfile,
				allowedHosts, false, violations);
		validateClientId(prefix, auth, violations);
		validateAuthorizationCodeClientAuth(prefix, auth, violations);
		validateRefreshSkew(prefix, auth, violations);
		validateKeepAliveInterval(prefix, auth, violations);
		if (hasStaticHeaderFields(auth)) {
			violations.add(prefix + ".auth must not mix static-header fields with oauth2-authorization-code");
		}
	}

	private static void validateClientCredentials(String prefix, ApiLinkProperties.AuthConfig auth,
			boolean localProfile, Set<String> allowedHosts, List<String> violations) {
		ApiLinkConfigValidator.validateAbsoluteUrl(prefix + ".auth.token-url", auth.tokenUrl(), localProfile,
				allowedHosts, false, violations);
		validateClientId(prefix, auth, violations);
		validateClientCredentialsAuthMethod(prefix, auth, violations);
		validateRefreshSkew(prefix, auth, violations);
		if (hasAuthorizationCodeOnlyFields(auth) || hasStaticHeaderFields(auth) || isNonBlank(auth.headerPrefix())) {
			violations.add(prefix
					+ ".auth must not mix authorization-code or static-header fields with oauth2-client-credentials");
		}
	}

	private static void validateStaticHeader(String prefix, ApiLinkProperties.AuthConfig auth,
			List<String> violations) {
		if (!OutboundHeaderPolicy.isValidHeaderName(auth.headerName())) {
			violations.add(prefix + ".auth.header-name must be a valid non-blank HTTP header name");
		}
		if (auth.value() == null || auth.value().isBlank() || containsCrLf(auth.value())) {
			violations.add(prefix + ".auth.value must be non-blank and must not contain CR/LF characters");
		}
		if (auth.headerPrefix() != null && containsCrLf(auth.headerPrefix())) {
			violations.add(prefix + ".auth.header-prefix must not contain CR/LF characters");
		}
		if (isNonBlank(auth.authorizeUrl()) || isNonBlank(auth.tokenUrl())) {
			violations.add(prefix + ".auth must not mix OAuth URLs with static-header");
		}
	}

	private static void validateClientId(String prefix, ApiLinkProperties.AuthConfig auth, List<String> violations) {
		if (auth.clientId() == null || auth.clientId().isBlank()) {
			violations.add(prefix + ".auth.client-id must not be blank");
		}
	}

	private static void validateAuthorizationCodeClientAuth(String prefix, ApiLinkProperties.AuthConfig auth,
			List<String> violations) {
		String method = auth.effectiveClientAuthMethod();
		if (!VALID_CLIENT_AUTH_METHODS.contains(method)) {
			violations.add(prefix + ".auth.client-auth-method must be one of " + VALID_CLIENT_AUTH_METHODS);
		}
		else if (!"none".equals(method) && (auth.clientSecret() == null || auth.clientSecret().isBlank())) {
			violations.add(prefix + ".auth.client-secret must not be blank when client-auth-method is " + method);
		}
	}

	private static void validateClientCredentialsAuthMethod(String prefix, ApiLinkProperties.AuthConfig auth,
			List<String> violations) {
		String method = auth.effectiveClientAuthMethod();
		if (!VALID_CLIENT_CREDENTIALS_AUTH_METHODS.contains(method)) {
			violations.add(prefix + ".auth.client-auth-method must be one of " + VALID_CLIENT_CREDENTIALS_AUTH_METHODS
					+ " for oauth2-client-credentials");
		}
		else if (auth.clientSecret() == null || auth.clientSecret().isBlank()) {
			violations.add(prefix + ".auth.client-secret must not be blank for oauth2-client-credentials");
		}
	}

	private static void validateRefreshSkew(String prefix, ApiLinkProperties.AuthConfig auth, List<String> violations) {
		if (auth.effectiveRefreshSkewSeconds() < 0) {
			violations.add(prefix + ".auth.refresh-skew-seconds must be >= 0");
		}
	}

	private static void validateKeepAliveInterval(String prefix, ApiLinkProperties.AuthConfig auth,
			List<String> violations) {
		int keepAliveHours = auth.effectiveKeepAliveIntervalHours();
		if (keepAliveHours < ApiLinkProperties.AuthConfig.MIN_KEEP_ALIVE_INTERVAL_HOURS
				|| keepAliveHours > ApiLinkProperties.AuthConfig.MAX_KEEP_ALIVE_INTERVAL_HOURS) {
			violations.add(prefix + ".auth.keep-alive-interval-hours must be between "
					+ ApiLinkProperties.AuthConfig.MIN_KEEP_ALIVE_INTERVAL_HOURS + " and "
					+ ApiLinkProperties.AuthConfig.MAX_KEEP_ALIVE_INTERVAL_HOURS);
		}
	}

	private static boolean hasAuthorizationCodeOnlyFields(ApiLinkProperties.AuthConfig auth) {
		return isNonBlank(auth.authorizeUrl()) || auth.pkceEnabled() != null || !auth.extraAuthorizeParams().isEmpty();
	}

	private static boolean hasStaticHeaderFields(ApiLinkProperties.AuthConfig auth) {
		return isNonBlank(auth.headerName()) || isNonBlank(auth.value());
	}

	private static boolean containsCrLf(String value) {
		return value.indexOf('\r') >= 0 || value.indexOf('\n') >= 0;
	}

	private static boolean isNonBlank(String value) {
		return value != null && !value.isBlank();
	}

}
