package io.github.agrosu.apilink.server.config;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;
import java.util.Map;

import io.github.agrosu.apilink.config.ApiLinkProperties;
import org.junit.jupiter.api.Test;
import org.springframework.boot.context.properties.bind.Bindable;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.mock.env.MockEnvironment;

class ServerEdgeConfigValidatorTest {

	private static final String MCP_TOKEN = "mcp-token-0123456789abcdef0123456789abcdef";

	private static final String ADMIN_TOKEN = "admin-token-0123456789abcdef0123456789abcd";

	private static final String AES_KEY_32 = Base64.getEncoder()
		.encodeToString("0123456789abcdef0123456789abcdef".getBytes(StandardCharsets.UTF_8));

	@Test
	void rejectsShortEmptyAndOverlappingBearerTokensOutsideLocal() {
		ApiLinkProperties base = staticOnlyProperties();

		ApiLinkProperties shortToken = new ApiLinkProperties(1,
				new ApiLinkProperties.SecurityProperties(List.of("too-short"), List.of(ADMIN_TOKEN), 65536, List.of()),
				base.oauth(), base.defaults(), base.services());
		assertThatThrownBy(() -> validator(shortToken).validateServerEdge()).isInstanceOf(IllegalStateException.class)
			.hasMessageContaining("at least 32 characters");

		ApiLinkProperties overlapping = new ApiLinkProperties(1,
				new ApiLinkProperties.SecurityProperties(List.of(MCP_TOKEN), List.of(MCP_TOKEN), 65536, List.of()),
				base.oauth(), base.defaults(), base.services());
		assertThatThrownBy(() -> validator(overlapping).validateServerEdge()).isInstanceOf(IllegalStateException.class)
			.hasMessageContaining("must be distinct");

		ApiLinkProperties blankToken = new ApiLinkProperties(1,
				new ApiLinkProperties.SecurityProperties(List.of(""), List.of(ADMIN_TOKEN), 65536, List.of()),
				base.oauth(), base.defaults(), base.services());
		assertThatThrownBy(() -> validator(blankToken).validateServerEdge()).isInstanceOf(IllegalStateException.class)
			.hasMessageContaining("must not be blank");

		ApiLinkProperties paddedToken = new ApiLinkProperties(1,
				new ApiLinkProperties.SecurityProperties(List.of(" " + MCP_TOKEN + "\n"), List.of(ADMIN_TOKEN), 65536,
						List.of()),
				base.oauth(), base.defaults(), base.services());
		assertThatThrownBy(() -> validator(paddedToken).validateServerEdge()).isInstanceOf(IllegalStateException.class)
			.hasMessageContaining("must not contain whitespace or control characters");

		MockEnvironment localEnv = new MockEnvironment();
		localEnv.setActiveProfiles("local");
		assertThatCode(() -> new ServerEdgeConfigValidator(shortToken, localEnv).validateServerEdge())
			.doesNotThrowAnyException();
		assertThatThrownBy(() -> new ServerEdgeConfigValidator(paddedToken, localEnv).validateServerEdge())
			.isInstanceOf(IllegalStateException.class)
			.hasMessageContaining("whitespace");
	}

	@Test
	void validatesOAuthPublicBaseUrlAndRateLimitSettingsWhenEnabled() {
		ApiLinkProperties base = staticOnlyProperties();

		ApiLinkProperties httpPublicUrl = new ApiLinkProperties(1, base.security(),
				new ApiLinkProperties.OAuthProperties(true, "http://apilink.example.com", 300, 30, "v1",
						Map.of("v1", AES_KEY_32)),
				base.defaults(), base.services());
		assertThatThrownBy(() -> validator(httpPublicUrl).validateServerEdge())
			.isInstanceOf(IllegalStateException.class)
			.hasMessageContaining("public-base-url must use https scheme");

		ApiLinkProperties nonPositiveTtlAndRate = new ApiLinkProperties(1, base.security(),
				new ApiLinkProperties.OAuthProperties(true, "https://apilink.example.com", 0, 0, "v1",
						Map.of("v1", AES_KEY_32)),
				base.defaults(), base.services());
		assertThatThrownBy(() -> validator(nonPositiveTtlAndRate).validateServerEdge())
			.isInstanceOf(IllegalStateException.class)
			.hasMessageContaining("state-ttl-seconds must be > 0")
			.hasMessageContaining("public-endpoint-requests-per-minute must be > 0");
	}

	@Test
	void validatesAllowedMcpOriginsFailClosed() {
		ApiLinkProperties base = staticOnlyProperties();

		ApiLinkProperties validHttps = new ApiLinkProperties(1,
				new ApiLinkProperties.SecurityProperties(List.of(MCP_TOKEN), List.of(ADMIN_TOKEN), 65536,
						List.of("https://app.example.com", "https://studio.example.com:8443")),
				base.oauth(), base.defaults(), base.services());
		assertThatCode(() -> validator(validHttps).validateServerEdge()).doesNotThrowAnyException();

		ApiLinkProperties localHttp = new ApiLinkProperties(1,
				new ApiLinkProperties.SecurityProperties(List.of(MCP_TOKEN), List.of(ADMIN_TOKEN), 65536,
						List.of("http://127.0.0.1:5173")),
				base.oauth(), base.defaults(), base.services());
		assertThatThrownBy(() -> validator(localHttp).validateServerEdge()).isInstanceOf(IllegalStateException.class)
			.hasMessageContaining("allowed-mcp-origins[0]")
			.hasMessageContaining("https");
		MockEnvironment localEnv = new MockEnvironment();
		localEnv.setActiveProfiles("local");
		assertThatCode(() -> new ServerEdgeConfigValidator(localHttp, localEnv).validateServerEdge())
			.doesNotThrowAnyException();

		for (String badOrigin : List.of("", "   ", "*", "null", "NULL", "https://app.example.com/",
				"https://app.example.com/path", "https://app.example.com?a=1", "https://app.example.com#frag",
				"https://user:pass@app.example.com")) {
			ApiLinkProperties bad = new ApiLinkProperties(1,
					new ApiLinkProperties.SecurityProperties(List.of(MCP_TOKEN), List.of(ADMIN_TOKEN), 65536,
							List.of(badOrigin)),
					base.oauth(), base.defaults(), base.services());
			assertThatThrownBy(() -> validator(bad).validateServerEdge())
				.as("Expected failure for origin: %s", badOrigin)
				.isInstanceOf(IllegalStateException.class)
				.hasMessageContaining("allowed-mcp-origins[0]");
		}
	}

	@Test
	void earlyOAuthBootHooksUseSpringBinderAndPreserveYamlReadinessList() {
		MockEnvironment yesEnv = new MockEnvironment().withProperty("apilink.oauth.enabled", "yes");
		OAuthAutoConfigurationImportFilter filter = new OAuthAutoConfigurationImportFilter();
		filter.setEnvironment(yesEnv);
		boolean[] matchesYes = filter
			.match(new String[] { "org.springframework.boot.jdbc.autoconfigure.DataSourceAutoConfiguration" }, null);
		assertThat(matchesYes).containsExactly(true);

		MockEnvironment paddedTrueEnv = new MockEnvironment().withProperty("apilink.oauth.enabled", " true ");
		filter.setEnvironment(paddedTrueEnv);
		boolean[] matchesPadded = filter
			.match(new String[] { "org.springframework.boot.flyway.autoconfigure.FlywayAutoConfiguration" }, null);
		assertThat(matchesPadded).containsExactly(true);

		MockEnvironment listEnv = new MockEnvironment().withProperty("apilink.oauth.enabled", "yes")
			.withProperty("management.endpoint.health.group.readiness.include[0]", "readinessState")
			.withProperty("management.endpoint.health.group.readiness.include[1]", "diskSpace");
		new OAuthReadinessEnvironmentPostProcessor().postProcessEnvironment(listEnv, null);

		List<String> boundInclude = Binder.get(listEnv)
			.bind("management.endpoint.health.group.readiness.include", Bindable.listOf(String.class))
			.orElse(List.of());
		assertThat(boundInclude).containsExactly("readinessState", "diskSpace", "db");
	}

	private static ServerEdgeConfigValidator validator(ApiLinkProperties properties) {
		return new ServerEdgeConfigValidator(properties, new MockEnvironment());
	}

	private static ApiLinkProperties staticOnlyProperties() {
		return new ApiLinkProperties(1,
				new ApiLinkProperties.SecurityProperties(List.of(MCP_TOKEN), List.of(ADMIN_TOKEN), 65536, List.of()),
				new ApiLinkProperties.OAuthProperties(false, "", 300, 30, "v1", Map.of()),
				new ApiLinkProperties.DefaultsProperties(25, 200, 3000, 15000, 1_048_576, 24_576, null, null, null),
				Map.of());
	}

}
