package io.github.agrosu.apilink.server.oauth;

import java.net.URI;
import java.time.Duration;
import java.util.Objects;

import io.github.agrosu.apilink.config.ApiLinkProperties;
import io.github.agrosu.apilink.config.RuntimeProfile;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.http.ResponseCookie;
import org.springframework.stereotype.Component;

@Component
@ConditionalOnProperty(prefix = "apilink.oauth", name = "enabled", havingValue = "true")
public class OAuth2CookiePolicy {

	private final ApiLinkProperties properties;

	private final boolean secureCookie;

	@Autowired
	public OAuth2CookiePolicy(ApiLinkProperties properties, RuntimeProfile runtimeProfile) {
		this(properties, !Objects.requireNonNull(runtimeProfile, "runtimeProfile must not be null").isLocalOnly());
	}

	OAuth2CookiePolicy(ApiLinkProperties properties, boolean secureCookie) {
		this.properties = Objects.requireNonNull(properties, "properties must not be null");
		this.secureCookie = secureCookie;
	}

	public ResponseCookie createBindingCookie(String serviceId, String browserNonce) {
		return ResponseCookie.from(OAuth2SetupController.BINDING_COOKIE_NAME, browserNonce)
			.httpOnly(true)
			.secure(secureCookie)
			.sameSite("Lax")
			.path(callbackCookiePath(serviceId))
			.maxAge(Duration.ofSeconds(properties.oauth().stateTtlSeconds()))
			.build();
	}

	public ResponseCookie clearBindingCookie(String serviceId) {
		return ResponseCookie.from(OAuth2SetupController.BINDING_COOKIE_NAME, "")
			.httpOnly(true)
			.secure(secureCookie)
			.sameSite("Lax")
			.path(callbackCookiePath(serviceId))
			.maxAge(Duration.ZERO)
			.build();
	}

	private String callbackCookiePath(String serviceId) {
		String url = trimTrailingSlash(properties.oauth().publicBaseUrl()) + callbackPath(serviceId);
		try {
			String rawPath = URI.create(url).getRawPath();
			if (rawPath != null && !rawPath.isBlank()) {
				return rawPath;
			}
		}
		catch (IllegalArgumentException ignored) {
		}
		return callbackPath(serviceId);
	}

	private static String callbackPath(String serviceId) {
		return "/oauth/" + serviceId + "/callback";
	}

	private static String trimTrailingSlash(String url) {
		if (url == null) {
			return "";
		}
		String trimmed = url.trim();
		return trimmed.endsWith("/") ? trimmed.substring(0, trimmed.length() - 1) : trimmed;
	}

}
