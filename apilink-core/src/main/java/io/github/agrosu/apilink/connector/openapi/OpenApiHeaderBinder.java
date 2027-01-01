package io.github.agrosu.apilink.connector.openapi;

import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

import io.github.agrosu.apilink.config.ApiLinkProperties;
import io.github.agrosu.apilink.http.OutboundHeaderPolicy;
import io.github.agrosu.apilink.spi.ApiLinkException;
import io.github.agrosu.apilink.spi.CredentialProvider;
import org.springframework.http.HttpHeaders;

final class OpenApiHeaderBinder {

	private OpenApiHeaderBinder() {
	}

	static Map<String, String> validateAndExtractHeaders(Map<String, Object> headerParams,
			ApiLinkProperties.ServiceConfig serviceConfig, CredentialProvider.ResolvedCredential credential) {
		String configuredStaticHeader = resolveStaticAuthHeaderLower(serviceConfig);
		String credentialHeaderLower = resolveCredentialHeaderLower(credential);

		Map<String, String> result = new LinkedHashMap<>();
		Map<String, String> lowerToKey = new LinkedHashMap<>();
		putCaseInsensitiveHeader(result, lowerToKey, HttpHeaders.ACCEPT, OpenApiConnector.DEFAULT_ACCEPT_HEADER);
		putCaseInsensitiveHeader(result, lowerToKey, HttpHeaders.USER_AGENT, OpenApiConnector.DEFAULT_USER_AGENT);

		Set<String> lockedDefaultHeadersLower = applyServiceDefaultHeaders(serviceConfig, configuredStaticHeader,
				credentialHeaderLower, result, lowerToKey);
		applyRuntimeHeaders(headerParams, configuredStaticHeader, credentialHeaderLower, lockedDefaultHeadersLower,
				result, lowerToKey);
		return result;
	}

	private static Set<String> applyServiceDefaultHeaders(ApiLinkProperties.ServiceConfig serviceConfig,
			String configuredStaticHeader, String credentialHeaderLower, Map<String, String> result,
			Map<String, String> lowerToKey) {
		Set<String> lockedLower = new HashSet<>();
		Map<String, String> defaults = serviceConfig == null ? Map.of() : serviceConfig.defaultHeaders();
		for (Map.Entry<String, String> entry : defaults.entrySet()) {
			String name = entry.getKey();
			String val = entry.getValue();
			if (!OutboundHeaderPolicy.isValidHeaderName(name)) {
				throw ApiLinkException.invalidArguments("Invalid configured default header name: " + name);
			}
			String lower = name.toLowerCase(Locale.ROOT);
			if (isDisallowedHeader(name, lower, configuredStaticHeader, credentialHeaderLower)) {
				throw ApiLinkException.invalidArguments("Forbidden configured default header: " + name);
			}
			if (val == null || OutboundHeaderPolicy.containsIllegalHeaderValueChar(val)) {
				throw ApiLinkException
					.invalidArguments("Configured default header value contains illegal control characters: " + name);
			}
			putCaseInsensitiveHeader(result, lowerToKey, name, val);
			lockedLower.add(lower);
		}
		return lockedLower;
	}

	private static void applyRuntimeHeaders(Map<String, Object> headerParams, String configuredStaticHeader,
			String credentialHeaderLower, Set<String> lockedDefaultHeadersLower, Map<String, String> result,
			Map<String, String> lowerToKey) {
		for (Map.Entry<String, Object> entry : headerParams.entrySet()) {
			String name = entry.getKey();
			Object rawVal = entry.getValue();
			if (rawVal == null) {
				continue;
			}
			if (!OutboundHeaderPolicy.isValidHeaderName(name)) {
				throw ApiLinkException.invalidArguments("Invalid header name: " + name);
			}
			String lower = name.toLowerCase(Locale.ROOT);
			if (isDisallowedHeader(name, lower, configuredStaticHeader, credentialHeaderLower)) {
				throw ApiLinkException.invalidArguments("Forbidden outbound header: " + name);
			}
			if (lockedDefaultHeadersLower.contains(lower)) {
				throw ApiLinkException
					.invalidArguments("Runtime caller cannot override configured service default header: " + name);
			}
			String val = OpenApiTargetUriBuilder.stringifyScalar(rawVal, "headers." + name);
			if (OutboundHeaderPolicy.containsIllegalHeaderValueChar(val)) {
				throw ApiLinkException.invalidArguments("Header value contains illegal control characters: " + name);
			}
			putCaseInsensitiveHeader(result, lowerToKey, name, val);
		}
	}

	private static boolean isDisallowedHeader(String name, String lower, String configuredStaticHeader,
			String credentialHeaderLower) {
		return OutboundHeaderPolicy.isForbiddenHeaderName(name) || lower.equals(configuredStaticHeader)
				|| lower.equals(credentialHeaderLower);
	}

	private static String resolveStaticAuthHeaderLower(ApiLinkProperties.ServiceConfig serviceConfig) {
		if (serviceConfig == null || serviceConfig.auth() == null || !serviceConfig.auth().isStaticHeader()) {
			return "";
		}
		String headerName = serviceConfig.auth().headerName();
		return headerName == null ? "" : headerName.toLowerCase(Locale.ROOT);
	}

	private static String resolveCredentialHeaderLower(CredentialProvider.ResolvedCredential credential) {
		if (credential == null || credential.headerName() == null) {
			return "";
		}
		return credential.headerName().toLowerCase(Locale.ROOT);
	}

	private static void putCaseInsensitiveHeader(Map<String, String> headers, Map<String, String> lowerToKey,
			String name, String value) {
		String lower = name.toLowerCase(Locale.ROOT);
		String previousKey = lowerToKey.put(lower, name);
		if (previousKey != null && !previousKey.equals(name)) {
			headers.remove(previousKey);
		}
		headers.put(name, value);
	}

}
