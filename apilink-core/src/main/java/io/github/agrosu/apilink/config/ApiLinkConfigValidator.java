package io.github.agrosu.apilink.config;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Pattern;

import io.github.agrosu.apilink.http.OutboundHeaderPolicy;
import io.github.agrosu.apilink.http.SsrfIpValidator;
import org.springframework.beans.factory.InitializingBean;
import org.springframework.core.env.Environment;
import org.springframework.core.env.Profiles;
import org.springframework.stereotype.Component;

@Component
public class ApiLinkConfigValidator implements InitializingBean {

	public static final int SUPPORTED_SCHEMA_VERSION = 1;

	public static final int MIN_BEARER_TOKEN_LENGTH = 32;

	public static final int MIN_RESPONSE_RETURN_BYTES = 16_384;

	public static final int MAX_RESPONSE_RETURN_BYTES = 32_768;

	public static final int AES_256_KEY_BYTES = 32;

	public static final int MAX_TOOL_NAME_LENGTH = 64;

	private static final Pattern SERVICE_ID_PATTERN = Pattern.compile("^[a-zA-Z0-9_-]{1,32}$");

	private static final Pattern SHA256_HEX_PATTERN = Pattern.compile("^[0-9a-fA-F]{64}$");

	private static final Set<String> VALID_BUILT_IN_PII_PATTERNS = Set.of("email", "phone", "jwt", "bearer");

	private final ApiLinkProperties properties;

	private final Environment environment;

	public ApiLinkConfigValidator(ApiLinkProperties properties, Environment environment) {
		this.properties = Objects.requireNonNull(properties, "properties must not be null");
		this.environment = Objects.requireNonNull(environment, "environment must not be null");
	}

	@Override
	public void afterPropertiesSet() {
		validateCore();
	}

	public void validateCore() {
		List<String> violations = collectCoreViolations();
		if (!violations.isEmpty()) {
			throw new IllegalStateException("Invalid ApiLink configuration (fail-closed startup abort):\n - "
					+ String.join("\n - ", violations));
		}
	}

	public List<String> collectCoreViolations() {
		List<String> violations = new ArrayList<>();

		boolean localProfile = environment.acceptsProfiles(Profiles.of("local"));
		boolean prodProfile = environment.acceptsProfiles(Profiles.of("prod"));
		if (localProfile && prodProfile) {
			violations.add("Refusing to boot with both 'local' and 'prod' Spring profiles active simultaneously");
		}
		if (properties.schemaVersion() == null || properties.schemaVersion() != SUPPORTED_SCHEMA_VERSION) {
			violations.add("apilink.schema-version must be " + SUPPORTED_SCHEMA_VERSION);
		}

		validateDefaults(properties.defaults(), violations);
		boolean oauthEnabled = properties.oauth().isEnabled();
		if (oauthEnabled) {
			validateOAuthKeyRing(properties.oauth(), violations);
		}
		validateServices(properties.services(), properties.defaults(), oauthEnabled, localProfile, violations);
		return violations;
	}

	private void validateDefaults(ApiLinkProperties.DefaultsProperties defaults, List<String> violations) {
		validateDefaultBudgets(defaults, violations);
		validateDefaultRateLimits(defaults.rateLimit(), violations);
		validateDefaultPiiRedaction(defaults.piiRedaction(), violations);
	}

	private void validateDefaultBudgets(ApiLinkProperties.DefaultsProperties defaults, List<String> violations) {
		if (defaults.maxToolsPerService() <= 0) {
			violations.add("apilink.defaults.max-tools-per-service must be > 0");
		}
		if (defaults.maxDescriptionChars() <= 0) {
			violations.add("apilink.defaults.max-description-chars must be > 0");
		}
		if (defaults.connectTimeoutMs() <= 0) {
			violations.add("apilink.defaults.connect-timeout-ms must be > 0");
		}
		if (defaults.readTimeoutMs() <= 0) {
			violations.add("apilink.defaults.read-timeout-ms must be > 0");
		}
		if (defaults.maxResponseReadBytes() <= 0) {
			violations.add("apilink.defaults.max-response-read-bytes must be > 0");
		}
		int returnBytes = defaults.maxResponseReturnBytes();
		if (returnBytes < MIN_RESPONSE_RETURN_BYTES || returnBytes > MAX_RESPONSE_RETURN_BYTES) {
			violations.add("apilink.defaults.max-response-return-bytes must be within [" + MIN_RESPONSE_RETURN_BYTES
					+ ", " + MAX_RESPONSE_RETURN_BYTES + "]");
		}
		if (defaults.maxResponseReadBytes() > 0 && returnBytes > defaults.maxResponseReadBytes()) {
			violations.add("apilink.defaults.max-response-return-bytes must be <= max-response-read-bytes");
		}
	}

	private void validateDefaultRateLimits(ApiLinkProperties.RateLimitProperties rateLimit, List<String> violations) {
		if (rateLimit.perInstanceReadPerMinute() <= 0) {
			violations.add("apilink.defaults.rate-limit.per-instance-read-per-minute must be > 0");
		}
		if (rateLimit.perInstanceWritePerMinute() <= 0) {
			violations.add("apilink.defaults.rate-limit.per-instance-write-per-minute must be > 0");
		}
		if (rateLimit.perInstanceWritePerHour() <= 0) {
			violations.add("apilink.defaults.rate-limit.per-instance-write-per-hour must be > 0");
		}
		if (rateLimit.perInstanceWritePerHour() < rateLimit.perInstanceWritePerMinute()) {
			violations.add(
					"apilink.defaults.rate-limit.per-instance-write-per-hour must be >= per-instance-write-per-minute");
		}
	}

	private void validateDefaultPiiRedaction(ApiLinkProperties.PiiRedactionProperties pii, List<String> violations) {
		if (Boolean.TRUE.equals(pii.enabled()) && (pii.mask() == null || pii.mask().isBlank())) {
			violations.add("apilink.defaults.pii-redaction.mask must not be blank when redaction is enabled");
		}
		validateNonBlankList("apilink.defaults.pii-redaction.field-names", pii.fieldNames(), violations);
		validateNonBlankList("apilink.defaults.pii-redaction.exclude-field-names", pii.excludeFieldNames(), violations);
		for (String builtIn : pii.builtInPatterns()) {
			if (builtIn == null || !VALID_BUILT_IN_PII_PATTERNS.contains(builtIn.toLowerCase(Locale.ROOT))) {
				violations
					.add("apilink.defaults.pii-redaction.built-in-patterns contains unsupported entry: " + builtIn);
			}
		}
		validateRe2jPatterns("apilink.defaults.pii-redaction.custom-re2j-patterns", pii.customRe2jPatterns(),
				violations);
	}

	private void validateOAuthKeyRing(ApiLinkProperties.OAuthProperties oauth, List<String> violations) {
		String activeKeyId = oauth.activeKeyId();
		Map<String, String> keys = oauth.encryptionKeys();
		if (activeKeyId == null || activeKeyId.isBlank()) {
			violations.add("apilink.oauth.active-key-id must not be blank when apilink.oauth.enabled=true");
		}
		if (keys == null || keys.isEmpty()) {
			violations.add(
					"apilink.oauth.encryption-keys must contain at least one 32-byte Base64 AES key when apilink.oauth.enabled=true");
			return;
		}
		if (activeKeyId != null && !activeKeyId.isBlank() && !keys.containsKey(activeKeyId)) {
			violations.add("apilink.oauth.active-key-id '" + activeKeyId
					+ "' is not present in apilink.oauth.encryption-keys");
		}
		for (Map.Entry<String, String> entry : keys.entrySet()) {
			validateEncryptionKeyEntry(entry.getKey(), entry.getValue(), violations);
		}
	}

	private void validateEncryptionKeyEntry(String keyId, String encoded, List<String> violations) {
		if (keyId == null || keyId.isBlank()) {
			violations.add("apilink.oauth.encryption-keys contains a blank key id");
			return;
		}
		if (encoded == null || encoded.isBlank()) {
			violations.add("apilink.oauth.encryption-keys." + keyId + " must not be blank");
			return;
		}
		try {
			byte[] decoded = Base64.getDecoder().decode(encoded.trim());
			if (decoded.length != AES_256_KEY_BYTES) {
				violations.add("apilink.oauth.encryption-keys." + keyId + " must decode to exactly " + AES_256_KEY_BYTES
						+ " bytes (got " + decoded.length + ")");
			}
		}
		catch (IllegalArgumentException ex) {
			violations.add("apilink.oauth.encryption-keys." + keyId + " is not valid Base64");
		}
	}

	private void validateServices(Map<String, ApiLinkProperties.ServiceConfig> services,
			ApiLinkProperties.DefaultsProperties defaults, boolean oauthEnabled, boolean localProfile,
			List<String> violations) {
		for (Map.Entry<String, ApiLinkProperties.ServiceConfig> entry : services.entrySet()) {
			String serviceId = entry.getKey();
			ApiLinkProperties.ServiceConfig service = entry.getValue();
			String prefix = "apilink.services." + serviceId;

			if (serviceId == null || !SERVICE_ID_PATTERN.matcher(serviceId).matches() || serviceId.contains("__")) {
				violations.add(prefix + " serviceId must match [a-zA-Z0-9_-]{1,32} and must not contain '__'");
			}
			if (service == null) {
				violations.add(prefix + " must not be null");
				continue;
			}
			validateSingleService(prefix, serviceId, service, defaults, oauthEnabled, localProfile, violations);
		}
	}

	private void validateSingleService(String prefix, String serviceId, ApiLinkProperties.ServiceConfig service,
			ApiLinkProperties.DefaultsProperties defaults, boolean oauthEnabled, boolean localProfile,
			List<String> violations) {
		validateSpec(prefix, service, violations);
		Set<String> normalizedAllowedHosts = validateAllowedHosts(prefix, service.allowedHosts(), localProfile,
				violations);
		validateAbsoluteUrl(prefix + ".base-url", service.baseUrl(), localProfile, normalizedAllowedHosts, true,
				violations);

		if (service.connectTimeoutMs() != null && service.connectTimeoutMs() <= 0) {
			violations.add(prefix + ".connect-timeout-ms must be > 0");
		}
		if (service.readTimeoutMs() != null && service.readTimeoutMs() <= 0) {
			violations.add(prefix + ".read-timeout-ms must be > 0");
		}

		AuthConfigValidator.validate(prefix, service.auth(), oauthEnabled, localProfile, normalizedAllowedHosts,
				violations);
		validateDefaultHeaders(prefix, service.defaultHeaders(), service.auth(), violations);
		validateServiceOverrides(prefix, service, defaults, violations);
		ExposeConfigValidator.validate(prefix, serviceId, service.expose(), violations);
	}

	private void validateSpec(String prefix, ApiLinkProperties.ServiceConfig service, List<String> violations) {
		String specPath = service.specPath();
		if (specPath == null || specPath.isBlank()) {
			violations.add(prefix + ".spec-path must not be blank");
		}
		else {
			String lower = specPath.trim().toLowerCase(Locale.ROOT);
			if (!lower.startsWith("classpath:") && !lower.startsWith("file:")) {
				violations.add(prefix + ".spec-path must use classpath: or file: scheme (remote specs are forbidden)");
			}
		}

		String sha256 = service.specSha256();
		if (sha256 == null || !SHA256_HEX_PATTERN.matcher(sha256.trim()).matches()) {
			violations.add(prefix + ".spec-sha256 must be a 64-character hexadecimal SHA-256 digest");
		}
	}

	private Set<String> validateAllowedHosts(String prefix, List<String> allowedHosts, boolean localProfile,
			List<String> violations) {
		Set<String> normalized = new HashSet<>();
		if (allowedHosts == null || allowedHosts.isEmpty()) {
			violations.add(prefix + ".allowed-hosts must contain at least one hostname");
			return normalized;
		}
		for (int i = 0; i < allowedHosts.size(); i++) {
			String rawHost = allowedHosts.get(i);
			if (rawHost == null || rawHost.isBlank()) {
				violations.add(prefix + ".allowed-hosts[" + i + "] must not be blank");
				continue;
			}
			String host = SsrfIpValidator.normalizeHostForMatch(rawHost);
			if (containsForbiddenHostSyntax(host)) {
				violations.add(prefix + ".allowed-hosts[" + i
						+ "] must be an exact hostname without scheme, path, or wildcards");
				continue;
			}
			if (!localProfile && isRawIpLiteral(host)) {
				violations.add(prefix + ".allowed-hosts[" + i + "] must not be a raw IP literal outside local profile");
				continue;
			}
			normalized.add(host);
		}
		return normalized;
	}

	private static boolean containsForbiddenHostSyntax(String host) {
		return host.contains("*") || host.contains("/") || host.contains(" ");
	}

	private void validateDefaultHeaders(String prefix, Map<String, String> defaultHeaders,
			ApiLinkProperties.AuthConfig auth, List<String> violations) {
		if (defaultHeaders == null || defaultHeaders.isEmpty()) {
			return;
		}
		String staticAuthHeaderLower = (auth != null && auth.isStaticHeader() && auth.headerName() != null)
				? auth.headerName().toLowerCase(Locale.ROOT) : "";
		Set<String> seenLowerNames = new HashSet<>();
		for (Map.Entry<String, String> entry : defaultHeaders.entrySet()) {
			String name = entry.getKey();
			String value = entry.getValue();
			if (!OutboundHeaderPolicy.isValidHeaderName(name)) {
				violations.add(prefix + ".default-headers contains invalid HTTP header name: " + name);
				continue;
			}
			String lower = name.toLowerCase(Locale.ROOT);
			if (!seenLowerNames.add(lower)) {
				violations.add(prefix + ".default-headers contains case-insensitive duplicate header: " + name);
			}
			if (OutboundHeaderPolicy.isForbiddenHeaderName(name) || lower.equals(staticAuthHeaderLower)) {
				violations.add(prefix + ".default-headers." + name + " is a forbidden or auth-colliding header");
			}
			if (value == null || OutboundHeaderPolicy.containsIllegalHeaderValueChar(value)) {
				violations.add(prefix + ".default-headers." + name
						+ " must not be null or contain illegal control characters");
			}
		}
	}

	private void validateServiceOverrides(String prefix, ApiLinkProperties.ServiceConfig service,
			ApiLinkProperties.DefaultsProperties defaults, List<String> violations) {
		validateServiceReturnBytes(prefix, service.maxResponseReturnBytes(), defaults, violations);
		validateServiceRateLimitOverride(prefix, service, defaults, violations);
		ApiLinkProperties.ServicePiiRedactionOverride pii = service.piiRedaction();
		if (pii != null) {
			validateNonBlankList(prefix + ".pii-redaction.extra-field-names", pii.extraFieldNames(), violations);
			validateRe2jPatterns(prefix + ".pii-redaction.extra-custom-re2j-patterns", pii.extraCustomRe2jPatterns(),
					violations);
		}
	}

	private void validateServiceReturnBytes(String prefix, Integer returnBytes,
			ApiLinkProperties.DefaultsProperties defaults, List<String> violations) {
		if (returnBytes == null) {
			return;
		}
		if (returnBytes < MIN_RESPONSE_RETURN_BYTES || returnBytes > MAX_RESPONSE_RETURN_BYTES) {
			violations.add(prefix + ".max-response-return-bytes must be within [" + MIN_RESPONSE_RETURN_BYTES + ", "
					+ MAX_RESPONSE_RETURN_BYTES + "]");
		}
		if (defaults.maxResponseReadBytes() > 0 && returnBytes > defaults.maxResponseReadBytes()) {
			violations.add(prefix + ".max-response-return-bytes must be <= apilink.defaults.max-response-read-bytes");
		}
	}

	private void validateServiceRateLimitOverride(String prefix, ApiLinkProperties.ServiceConfig service,
			ApiLinkProperties.DefaultsProperties defaults, List<String> violations) {
		ApiLinkProperties.ServiceRateLimitOverride rl = service.rateLimit();
		if (rl == null) {
			return;
		}
		if (rl.perInstanceReadPerMinute() != null && rl.perInstanceReadPerMinute() <= 0) {
			violations.add(prefix + ".rate-limit.per-instance-read-per-minute must be > 0");
		}
		if (rl.perInstanceWritePerMinute() != null && rl.perInstanceWritePerMinute() <= 0) {
			violations.add(prefix + ".rate-limit.per-instance-write-per-minute must be > 0");
		}
		if (rl.perInstanceWritePerHour() != null && rl.perInstanceWritePerHour() <= 0) {
			violations.add(prefix + ".rate-limit.per-instance-write-per-hour must be > 0");
		}
		ApiLinkProperties.RateLimitProperties effective = service.effectiveRateLimit(defaults);
		if (effective.perInstanceWritePerMinute() > 0 && effective.perInstanceWritePerHour() > 0
				&& effective.perInstanceWritePerHour() < effective.perInstanceWritePerMinute()) {
			violations.add(prefix + ".rate-limit effective per-instance-write-per-hour ("
					+ effective.perInstanceWritePerHour() + ") must be >= effective per-instance-write-per-minute ("
					+ effective.perInstanceWritePerMinute() + ")");
		}
	}

	public static void validateAbsoluteUrl(String propertyName, String rawUrl, boolean localProfile,
			Set<String> allowedHosts, boolean forbidQueryOrFragment, List<String> violations) {
		if (rawUrl == null || rawUrl.isBlank()) {
			violations.add(propertyName + " must not be blank");
			return;
		}
		URI uri;
		try {
			uri = new URI(rawUrl.trim());
		}
		catch (URISyntaxException ex) {
			violations.add(propertyName + " is not a valid URI");
			return;
		}

		String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
		boolean schemeAllowed = "https".equals(scheme) || (localProfile && "http".equals(scheme));
		if (!schemeAllowed) {
			violations
				.add(propertyName + " must use https scheme" + (localProfile ? " (or http under local profile)" : ""));
		}

		String host = uri.getHost();
		if (host == null || host.isBlank()) {
			violations.add(propertyName + " must include a valid host");
			return;
		}

		if (uri.getUserInfo() != null) {
			violations.add(propertyName + " must not embed userinfo credentials");
		}
		if (forbidQueryOrFragment && (uri.getQuery() != null || uri.getFragment() != null)) {
			violations.add(propertyName + " must not contain query parameters or fragments");
		}

		String normalizedHost = SsrfIpValidator.normalizeHostForMatch(host);
		if (!localProfile && isRawIpLiteral(normalizedHost)) {
			violations.add(propertyName + " must not use a raw IP literal outside local profile");
		}
		if (allowedHosts != null && !allowedHosts.isEmpty() && !allowedHosts.contains(normalizedHost)) {
			violations.add(propertyName + " host '" + normalizedHost + "' must be listed in allowed-hosts");
		}
	}

	static boolean isRawIpLiteral(String host) {
		return SsrfIpValidator.isRawIpLiteral(host);
	}

	public static boolean containsWhitespaceOrControl(String value) {
		for (int i = 0; i < value.length(); i++) {
			char ch = value.charAt(i);
			if (Character.isWhitespace(ch) || ch <= 0x1F || ch == 0x7F) {
				return true;
			}
		}
		return false;
	}

	static void validateNonBlankList(String propertyPrefix, List<String> items, List<String> violations) {
		for (int i = 0; i < items.size(); i++) {
			String item = items.get(i);
			if (item == null || item.isBlank()) {
				violations.add(propertyPrefix + "[" + i + "] must not be blank");
			}
		}
	}

	private static void validateRe2jPatterns(String propertyPrefix, Map<String, String> patterns,
			List<String> violations) {
		for (Map.Entry<String, String> entry : patterns.entrySet()) {
			String name = entry.getKey();
			String regex = entry.getValue();
			if (name == null || name.isBlank()) {
				violations.add(propertyPrefix + " contains a blank pattern name");
				continue;
			}
			if (regex == null || regex.isBlank()) {
				violations.add(propertyPrefix + "." + name + " must not be blank");
				continue;
			}
			try {
				com.google.re2j.Pattern.compile(regex);
			}
			catch (RuntimeException ex) {
				violations.add(propertyPrefix + "." + name + " is not a valid RE2J pattern: " + ex.getMessage());
			}
		}
	}

}
