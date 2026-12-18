package io.github.agrosu.apilink.server.config;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;

import io.github.agrosu.apilink.config.ApiLinkConfigValidator;
import io.github.agrosu.apilink.config.ApiLinkProperties;
import org.springframework.beans.factory.InitializingBean;
import org.springframework.core.env.Environment;
import org.springframework.core.env.Profiles;
import org.springframework.stereotype.Component;

/**
 * Fail-closed startup validator for standalone {@code apilink-server} edge security and
 * browser-bound OAuth setup settings (MCP/admin bearer tokens, MCP request byte cap,
 * opt-in MCP CORS origins, and OAuth public callback URL / state TTL / public rate
 * limit).
 */
@Component
public class ServerEdgeConfigValidator implements InitializingBean {

	public static final int MIN_BEARER_TOKEN_LENGTH = ApiLinkConfigValidator.MIN_BEARER_TOKEN_LENGTH;

	private final ApiLinkProperties properties;

	private final Environment environment;

	public ServerEdgeConfigValidator(ApiLinkProperties properties, Environment environment) {
		this.properties = Objects.requireNonNull(properties, "properties must not be null");
		this.environment = Objects.requireNonNull(environment, "environment must not be null");
	}

	@Override
	public void afterPropertiesSet() {
		validateServerEdge();
	}

	public void validateServerEdge() {
		List<String> violations = collectServerEdgeViolations();
		if (!violations.isEmpty()) {
			throw new IllegalStateException("Invalid ApiLink server configuration (fail-closed startup abort):\n - "
					+ String.join("\n - ", violations));
		}
	}

	public List<String> collectServerEdgeViolations() {
		List<String> violations = new ArrayList<>();
		boolean localProfile = environment.acceptsProfiles(Profiles.of("local"));

		validateSecurity(properties.security(), localProfile, violations);
		if (properties.oauth().isEnabled()) {
			validateOAuthEdgeSettings(properties.oauth(), localProfile, violations);
		}
		return violations;
	}

	private void validateSecurity(ApiLinkProperties.SecurityProperties security, boolean localProfile,
			List<String> violations) {
		Set<String> mcpTokens = validateTokenList("apilink.security.mcp-bearer-tokens", security.mcpBearerTokens(),
				localProfile, violations);
		Set<String> adminTokens = validateTokenList("apilink.security.admin-bearer-tokens",
				security.adminBearerTokens(), localProfile, violations);

		for (String token : mcpTokens) {
			if (adminTokens.contains(token)) {
				violations.add("apilink.security.mcp-bearer-tokens and admin-bearer-tokens must be distinct");
				break;
			}
		}

		if (security.mcpMaxRequestBytes() == null || security.mcpMaxRequestBytes() <= 0) {
			violations.add("apilink.security.mcp-max-request-bytes must be > 0");
		}

		validateAllowedMcpOrigins(security.allowedMcpOrigins(), localProfile, violations);
	}

	private void validateAllowedMcpOrigins(List<String> origins, boolean localProfile, List<String> violations) {
		if (origins == null || origins.isEmpty()) {
			return;
		}
		for (int i = 0; i < origins.size(); i++) {
			String prop = "apilink.security.allowed-mcp-origins[" + i + "]";
			String raw = origins.get(i);
			if (raw == null || raw.isBlank()) {
				violations.add(prop + " must not be blank");
				continue;
			}
			if (ApiLinkConfigValidator.containsWhitespaceOrControl(raw)) {
				violations.add(prop + " must not contain whitespace or control characters");
				continue;
			}
			String trimmed = raw.trim();
			if ("*".equals(trimmed) || "null".equalsIgnoreCase(trimmed)) {
				violations
					.add(prop + " must be an exact scheme://host[:port] origin (wildcards and 'null' are forbidden)");
				continue;
			}
			if (trimmed.endsWith("/")) {
				violations.add(prop + " must not have a trailing slash or path");
				continue;
			}
			URI uri;
			try {
				uri = new URI(trimmed);
			}
			catch (URISyntaxException ex) {
				violations.add(prop + " is not a valid origin URI");
				continue;
			}
			String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
			boolean schemeAllowed = "https".equals(scheme) || (localProfile && "http".equals(scheme));
			if (!schemeAllowed) {
				violations
					.add(prop + " must use https scheme" + (localProfile ? " (or http under local profile)" : ""));
			}
			String host = uri.getHost();
			if (host == null || host.isBlank()) {
				violations.add(prop + " must include a valid host");
				continue;
			}
			if (uri.getUserInfo() != null) {
				violations.add(prop + " must not embed userinfo");
			}
			if (uri.getRawPath() != null && !uri.getRawPath().isEmpty()) {
				violations.add(prop + " must not contain a path");
			}
			if (uri.getRawQuery() != null || uri.getRawFragment() != null) {
				violations.add(prop + " must not contain query parameters or fragments");
			}
		}
	}

	private Set<String> validateTokenList(String propertyName, List<String> tokens, boolean localProfile,
			List<String> violations) {
		Set<String> seen = new HashSet<>();
		if (tokens == null || tokens.isEmpty()) {
			violations.add(propertyName + " must contain at least one non-blank token");
			return seen;
		}
		for (int i = 0; i < tokens.size(); i++) {
			String token = tokens.get(i);
			if (token == null || token.isBlank()) {
				violations.add(propertyName + "[" + i + "] must not be blank");
				continue;
			}
			if (ApiLinkConfigValidator.containsWhitespaceOrControl(token)) {
				violations.add(propertyName + "[" + i + "] must not contain whitespace or control characters");
				continue;
			}
			if (!localProfile && token.length() < MIN_BEARER_TOKEN_LENGTH) {
				violations.add(propertyName + "[" + i + "] must be at least " + MIN_BEARER_TOKEN_LENGTH
						+ " characters outside local profile");
			}
			seen.add(token);
		}
		return seen;
	}

	private void validateOAuthEdgeSettings(ApiLinkProperties.OAuthProperties oauth, boolean localProfile,
			List<String> violations) {
		ApiLinkConfigValidator.validateAbsoluteUrl("apilink.oauth.public-base-url", oauth.publicBaseUrl(), localProfile,
				null, true, violations);

		if (oauth.stateTtlSeconds() <= 0) {
			violations.add("apilink.oauth.state-ttl-seconds must be > 0");
		}
		if (oauth.publicEndpointRequestsPerMinute() <= 0) {
			violations.add("apilink.oauth.public-endpoint-requests-per-minute must be > 0");
		}
	}

}
