package io.github.agrosu.apilink.config;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.OptionalLong;

import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import io.github.agrosu.apilink.gateway.AuditLogger;
import io.github.agrosu.apilink.spi.ActionType;
import io.github.agrosu.apilink.spi.CredentialProvider;
import io.github.agrosu.apilink.spi.ExecutionContext;
import org.junit.jupiter.api.Test;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.context.annotation.Configuration;
import org.springframework.mock.env.MockEnvironment;

class ApiLinkConfigValidatorTest {

	private static final String MCP_TOKEN = "mcp-token-0123456789abcdef0123456789abcdef";

	private static final String ADMIN_TOKEN = "admin-token-0123456789abcdef0123456789abcd";

	private static final String AES_KEY_32 = Base64.getEncoder()
		.encodeToString("0123456789abcdef0123456789abcdef".getBytes());

	private static final String VALID_SHA256 = "e1aaf788e85cc2f8d6ff5dc9e4441338c07ff3b7c5ab96a097e40bf397b723f8";

	@Test
	void validStaticHeaderConfigurationPasses() {
		ApiLinkProperties props = staticOnlyProperties();
		assertThatCode(() -> validator(props).validateCore()).doesNotThrowAnyException();
	}

	@Test
	void validOAuthConfigurationPasses() {
		ApiLinkProperties props = oauthEnabledProperties();
		assertThatCode(() -> validator(props).validateCore()).doesNotThrowAnyException();
	}

	@Test
	void rejectsUnsupportedSchemaVersion() {
		ApiLinkProperties base = staticOnlyProperties();
		ApiLinkProperties props = new ApiLinkProperties(2, base.security(), base.oauth(), base.defaults(),
				base.services());

		assertThatThrownBy(() -> validator(props).validateCore()).isInstanceOf(IllegalStateException.class)
			.hasMessageContaining("apilink.schema-version must be 1");
	}

	@Test
	void refusesToBootWhenLocalAndProdProfilesAreBothActive() {
		MockEnvironment env = new MockEnvironment();
		env.setActiveProfiles("local", "prod");

		assertThatThrownBy(() -> new ApiLinkConfigValidator(staticOnlyProperties(), env).validateCore())
			.isInstanceOf(IllegalStateException.class)
			.hasMessageContaining("local")
			.hasMessageContaining("prod");
	}

	@Test
	void coreValidationAllowsMissingServerEdgeTokensAndPublicBaseUrl() {
		ApiLinkProperties base = oauthEnabledProperties();
		ApiLinkProperties enterpriseCoreOnly = new ApiLinkProperties(1,
				new ApiLinkProperties.SecurityProperties(List.of(), List.of(), 65536, List.of()),
				new ApiLinkProperties.OAuthProperties(true, "", 0, 0, "v1", Map.of("v1", AES_KEY_32)), base.defaults(),
				base.services());
		assertThatCode(() -> validator(enterpriseCoreOnly).validateCore()).doesNotThrowAnyException();
	}

	@Test
	void rejectsOAuthServiceWhenOAuthVaultIsDisabled() {
		ApiLinkProperties oauthBase = oauthEnabledProperties();
		ApiLinkProperties mismatched = new ApiLinkProperties(1, oauthBase.security(),
				new ApiLinkProperties.OAuthProperties(false, "", 300, 30, "v1", Map.of()), oauthBase.defaults(),
				oauthBase.services());

		assertThatThrownBy(() -> validator(mismatched).validateCore()).isInstanceOf(IllegalStateException.class)
			.hasMessageContaining("apilink.oauth.enabled is false");
	}

	@Test
	void validatesOAuthEncryptionKeysAndPublicBaseUrlWhenEnabled() {
		ApiLinkProperties base = oauthEnabledProperties();

		ApiLinkProperties missingActiveKey = new ApiLinkProperties(1, base.security(),
				new ApiLinkProperties.OAuthProperties(true, "https://apilink.example.com", 300, 30, "v2",
						Map.of("v1", AES_KEY_32)),
				base.defaults(), base.services());
		assertThatThrownBy(() -> validator(missingActiveKey).validateCore()).isInstanceOf(IllegalStateException.class)
			.hasMessageContaining("active-key-id 'v2'");

		String key16Bytes = Base64.getEncoder().encodeToString("0123456789abcdef".getBytes());
		ApiLinkProperties wrongKeyLength = new ApiLinkProperties(1, base.security(),
				new ApiLinkProperties.OAuthProperties(true, "https://apilink.example.com", 300, 30, "v1",
						Map.of("v1", key16Bytes)),
				base.defaults(), base.services());
		assertThatThrownBy(() -> validator(wrongKeyLength).validateCore()).isInstanceOf(IllegalStateException.class)
			.hasMessageContaining("exactly 32 bytes");

		ApiLinkProperties invalidBase64 = new ApiLinkProperties(1, base.security(),
				new ApiLinkProperties.OAuthProperties(true, "https://apilink.example.com", 300, 30, "v1",
						Map.of("v1", "not!!valid!!base64")),
				base.defaults(), base.services());
		assertThatThrownBy(() -> validator(invalidBase64).validateCore()).isInstanceOf(IllegalStateException.class)
			.hasMessageContaining("not valid Base64");
	}

	@Test
	void enforcesMaxResponseReturnBytesBounds() {
		ApiLinkProperties base = staticOnlyProperties();

		assertThatCode(() -> validator(withReturnBytes(base, 16_384)).validateCore()).doesNotThrowAnyException();
		assertThatCode(() -> validator(withReturnBytes(base, 32_768)).validateCore()).doesNotThrowAnyException();

		assertThatThrownBy(() -> validator(withReturnBytes(base, 16_383)).validateCore())
			.isInstanceOf(IllegalStateException.class)
			.hasMessageContaining("max-response-return-bytes");
		assertThatThrownBy(() -> validator(withReturnBytes(base, 32_769)).validateCore())
			.isInstanceOf(IllegalStateException.class)
			.hasMessageContaining("max-response-return-bytes");
	}

	@Test
	void validatesCustomRe2jPatternsAndBuiltInPatterns() {
		ApiLinkProperties base = staticOnlyProperties();

		ApiLinkProperties badRegex = withPii(base, new ApiLinkProperties.PiiRedactionProperties(true, "[REDACTED]",
				List.of("email"), List.of(), List.of("email"), Map.of("broken", "[unclosed(")));
		assertThatThrownBy(() -> validator(badRegex).validateCore()).isInstanceOf(IllegalStateException.class)
			.hasMessageContaining("not a valid RE2J pattern");

		ApiLinkProperties badBuiltIn = withPii(base, new ApiLinkProperties.PiiRedactionProperties(true, "[REDACTED]",
				List.of("email"), List.of(), List.of("credit_card_typo"), Map.of()));
		assertThatThrownBy(() -> validator(badBuiltIn).validateCore()).isInstanceOf(IllegalStateException.class)
			.hasMessageContaining("unsupported entry");

		ApiLinkProperties blankFieldName = withPii(base, new ApiLinkProperties.PiiRedactionProperties(true,
				"[REDACTED]", List.of(" "), List.of(), List.of("email"), Map.of()));
		assertThatThrownBy(() -> validator(blankFieldName).validateCore()).isInstanceOf(IllegalStateException.class)
			.hasMessageContaining("field-names[0] must not be blank");

		ApiLinkProperties blankExcludeField = withPii(base, new ApiLinkProperties.PiiRedactionProperties(true,
				"[REDACTED]", List.of("email"), List.of(""), List.of("email"), Map.of()));
		assertThatThrownBy(() -> validator(blankExcludeField).validateCore()).isInstanceOf(IllegalStateException.class)
			.hasMessageContaining("exclude-field-names[0] must not be blank");

		ApiLinkProperties validCustom = withPii(base,
				new ApiLinkProperties.PiiRedactionProperties(true, "[REDACTED]", List.of("email"),
						List.of("nextPageToken"), List.of("email", "jwt"), Map.of("orderToken", "ORD-[0-9]{6}")));
		assertThatCode(() -> validator(validCustom).validateCore()).doesNotThrowAnyException();
	}

	@Test
	void enforcesLocalSpecPathsSha256HttpsAllowedHostsAndNonEmptyOperationIds() {
		ApiLinkProperties base = staticOnlyProperties();
		ApiLinkProperties.ServiceConfig valid = base.services().get("inventory");

		ApiLinkProperties remoteSpec = withService(base, "inventory",
				new ApiLinkProperties.ServiceConfig("https://evil.example.com/openapi.yaml", valid.specSha256(),
						valid.baseUrl(), valid.allowedHosts(), null, null, valid.auth(), valid.expose()));
		assertThatThrownBy(() -> validator(remoteSpec).validateCore()).isInstanceOf(IllegalStateException.class)
			.hasMessageContaining("classpath: or file:");

		ApiLinkProperties badSha = withService(base, "inventory", new ApiLinkProperties.ServiceConfig(valid.specPath(),
				"not-a-sha256", valid.baseUrl(), valid.allowedHosts(), null, null, valid.auth(), valid.expose()));
		assertThatThrownBy(() -> validator(badSha).validateCore()).isInstanceOf(IllegalStateException.class)
			.hasMessageContaining("64-character hexadecimal");

		ApiLinkProperties unlistedHost = withService(base, "inventory",
				new ApiLinkProperties.ServiceConfig(valid.specPath(), valid.specSha256(), "https://other.example.com",
						List.of("api.inventory.example.com"), null, null, valid.auth(), valid.expose()));
		assertThatThrownBy(() -> validator(unlistedHost).validateCore()).isInstanceOf(IllegalStateException.class)
			.hasMessageContaining("must be listed in allowed-hosts");

		ApiLinkProperties rawIpBaseUrl = withService(base, "inventory",
				new ApiLinkProperties.ServiceConfig(valid.specPath(), valid.specSha256(), "https://127.0.0.1",
						List.of("127.0.0.1"), null, null, valid.auth(), valid.expose()));
		assertThatThrownBy(() -> validator(rawIpBaseUrl).validateCore()).isInstanceOf(IllegalStateException.class)
			.hasMessageContaining("raw IP literal");

		ApiLinkProperties shorthandIpBaseUrl = withService(base, "inventory",
				new ApiLinkProperties.ServiceConfig(valid.specPath(), valid.specSha256(), "https://0x7f.0.0.1",
						List.of("0x7f.0.0.1"), null, null, valid.auth(), valid.expose()));
		assertThatThrownBy(() -> validator(shorthandIpBaseUrl).validateCore()).isInstanceOf(IllegalStateException.class)
			.hasMessageContaining("raw IP literal");

		ApiLinkProperties queryBaseUrl = withService(base, "inventory",
				new ApiLinkProperties.ServiceConfig(valid.specPath(), valid.specSha256(),
						"https://api.inventory.example.com/v1?env=prod", valid.allowedHosts(), null, null, valid.auth(),
						valid.expose()));
		assertThatThrownBy(() -> validator(queryBaseUrl).validateCore()).isInstanceOf(IllegalStateException.class)
			.hasMessageContaining("must not contain query parameters or fragments");

		ApiLinkProperties fragmentBaseUrl = withService(base, "inventory",
				new ApiLinkProperties.ServiceConfig(valid.specPath(), valid.specSha256(),
						"https://api.inventory.example.com/v1#section", valid.allowedHosts(), null, null, valid.auth(),
						valid.expose()));
		assertThatThrownBy(() -> validator(fragmentBaseUrl).validateCore()).isInstanceOf(IllegalStateException.class)
			.hasMessageContaining("must not contain query parameters or fragments");

		// Local profile: unbracketed "::1" in allowed-hosts matches bracketed
		// "http://[::1]:18089"
		ApiLinkProperties localIpv6 = withService(base, "inventory",
				new ApiLinkProperties.ServiceConfig(valid.specPath(), valid.specSha256(), "http://[::1]:18089",
						List.of("::1"), null, null, valid.auth(), valid.expose()));
		MockEnvironment localEnv = new MockEnvironment();
		localEnv.setActiveProfiles("local");
		assertThatCode(() -> new ApiLinkConfigValidator(localIpv6, localEnv).validateCore()).doesNotThrowAnyException();

		ApiLinkProperties emptyOps = withService(base, "inventory",
				new ApiLinkProperties.ServiceConfig(valid.specPath(), valid.specSha256(), valid.baseUrl(),
						valid.allowedHosts(), null, null, valid.auth(),
						new ApiLinkProperties.ExposeConfig(List.of(), List.of(), List.of())));
		assertThatThrownBy(() -> validator(emptyOps).validateCore()).isInstanceOf(IllegalStateException.class)
			.hasMessageContaining("operation-ids must contain at least one");
	}

	@Test
	void validatesStaticHeaderAndOAuthAuthStrategies() {
		ApiLinkProperties staticBase = staticOnlyProperties();
		ApiLinkProperties.ServiceConfig svc = staticBase.services().get("inventory");

		ApiLinkProperties rawApiKey = withService(staticBase, "inventory",
				new ApiLinkProperties.ServiceConfig(svc.specPath(), svc.specSha256(), svc.baseUrl(), svc.allowedHosts(),
						null, null, new ApiLinkProperties.AuthConfig("static-header", null, null, null, null, null,
								null, null, null, null, null, null, "X-API-Key", "", "raw-key-value"),
						svc.expose()));
		assertThatCode(() -> validator(rawApiKey).validateCore()).doesNotThrowAnyException();

		ApiLinkProperties crlfHeader = withService(staticBase, "inventory",
				new ApiLinkProperties.ServiceConfig(svc.specPath(), svc.specSha256(), svc.baseUrl(), svc.allowedHosts(),
						null, null, new ApiLinkProperties.AuthConfig("static-header", null, null, null, null, null,
								null, null, null, null, null, null, "X-API-Key", "", "bad\r\nX-Injected: 1"),
						svc.expose()));
		assertThatThrownBy(() -> validator(crlfHeader).validateCore()).isInstanceOf(IllegalStateException.class)
			.hasMessageContaining("CR/LF");

		ApiLinkProperties oauthBase = oauthEnabledProperties();
		ApiLinkProperties.ServiceConfig shop = oauthBase.services().get("shop");

		ApiLinkProperties missingSecret = withService(oauthBase, "shop", new ApiLinkProperties.ServiceConfig(
				shop.specPath(), shop.specSha256(), shop.baseUrl(), shop.allowedHosts(), null, null,
				new ApiLinkProperties.AuthConfig("oauth2-authorization-code",
						"https://auth.shop.example.com/oauth/authorize", "https://auth.shop.example.com/oauth/token",
						"client-id", "", "client_secret_basic", List.of("orders.read"), " ", true, 60, Map.of(),
						Map.of(), null, null, null),
				shop.expose()));
		assertThatThrownBy(() -> validator(missingSecret).validateCore()).isInstanceOf(IllegalStateException.class)
			.hasMessageContaining("client-secret must not be blank");

		ApiLinkProperties publicPkceClient = withService(oauthBase, "shop", new ApiLinkProperties.ServiceConfig(
				shop.specPath(), shop.specSha256(), shop.baseUrl(), shop.allowedHosts(), null, null,
				new ApiLinkProperties.AuthConfig("oauth2-authorization-code",
						"https://auth.shop.example.com/oauth/authorize", "https://auth.shop.example.com/oauth/token",
						"client-id", "", "none", List.of("orders.read"), " ", true, 60, Map.of(), Map.of(), null, null,
						null),
				shop.expose()));
		assertThatCode(() -> validator(publicPkceClient).validateCore()).doesNotThrowAnyException();
	}

	@Test
	void validatesOAuth2ClientCredentialsAuthStrategyWithoutDatabase() {
		ApiLinkProperties base = staticOnlyProperties();
		ApiLinkProperties.ServiceConfig svc = base.services().get("inventory");

		ApiLinkProperties validBasic = withService(base, "billing",
				new ApiLinkProperties.ServiceConfig(svc.specPath(), svc.specSha256(), "https://api.billing.example.com",
						List.of("api.billing.example.com", "auth.billing.example.com"), null, null,
						new ApiLinkProperties.AuthConfig("oauth2-client-credentials", null,
								"https://auth.billing.example.com/oauth/token", "billing-client", "billing-secret",
								"client_secret_basic", List.of("invoices.read"), " ", null, 60, Map.of(),
								Map.of("audience", "https://api.billing.example.com"), null, null, null),
						svc.expose()));
		assertThatCode(() -> validator(validBasic).validateCore()).doesNotThrowAnyException();

		ApiLinkProperties validPost = withService(base, "billing",
				new ApiLinkProperties.ServiceConfig(svc.specPath(), svc.specSha256(), "https://api.billing.example.com",
						List.of("api.billing.example.com", "auth.billing.example.com"), null, null,
						new ApiLinkProperties.AuthConfig("oauth2-client-credentials", null,
								"https://auth.billing.example.com/oauth/token", "billing-client", "billing-secret",
								"client_secret_post", List.of(), " ", null, 60, Map.of(), Map.of(), null, null, null),
						svc.expose()));
		assertThatCode(() -> validator(validPost).validateCore()).doesNotThrowAnyException();

		ApiLinkProperties noneAuthMethod = withService(base, "billing",
				new ApiLinkProperties.ServiceConfig(svc.specPath(), svc.specSha256(), "https://api.billing.example.com",
						List.of("api.billing.example.com", "auth.billing.example.com"), null, null,
						new ApiLinkProperties.AuthConfig("oauth2-client-credentials", null,
								"https://auth.billing.example.com/oauth/token", "billing-client", "billing-secret",
								"none", List.of(), " ", null, 60, Map.of(), Map.of(), null, null, null),
						svc.expose()));
		assertThatThrownBy(() -> validator(noneAuthMethod).validateCore()).isInstanceOf(IllegalStateException.class)
			.hasMessageContaining("client-auth-method")
			.hasMessageContaining("oauth2-client-credentials");

		ApiLinkProperties mixedFields = withService(base, "billing",
				new ApiLinkProperties.ServiceConfig(svc.specPath(), svc.specSha256(), "https://api.billing.example.com",
						List.of("api.billing.example.com", "auth.billing.example.com"), null, null,
						new ApiLinkProperties.AuthConfig("oauth2-client-credentials", null,
								"https://auth.billing.example.com/oauth/token", "billing-client", "billing-secret",
								"client_secret_basic", List.of(), " ", null, 60, Map.of("prompt", "consent"), Map.of(),
								null, null, null),
						svc.expose()));
		assertThatThrownBy(() -> validator(mixedFields).validateCore()).isInstanceOf(IllegalStateException.class)
			.hasMessageContaining("must not mix authorization-code or static-header fields");

		ApiLinkProperties mixedPkce = withService(base, "billing",
				new ApiLinkProperties.ServiceConfig(svc.specPath(), svc.specSha256(), "https://api.billing.example.com",
						List.of("api.billing.example.com", "auth.billing.example.com"), null, null,
						new ApiLinkProperties.AuthConfig("oauth2-client-credentials", null,
								"https://auth.billing.example.com/oauth/token", "billing-client", "billing-secret",
								"client_secret_basic", List.of(), " ", true, 60, Map.of(), Map.of(), null, null, null),
						svc.expose()));
		assertThatThrownBy(() -> validator(mixedPkce).validateCore()).isInstanceOf(IllegalStateException.class)
			.hasMessageContaining("must not mix authorization-code or static-header fields");
	}

	@Test
	void rejectsUnknownConfigurationFieldsAtBindingTime() {
		ApplicationContextRunner runner = new ApplicationContextRunner()
			.withUserConfiguration(PropertiesBindingTestConfig.class)
			.withPropertyValues("apilink.schema-version=1", "apilink.security.mcp-bearer-tokens[0]=" + MCP_TOKEN,
					"apilink.security.admin-bearer-tokens[0]=" + ADMIN_TOKEN, "apilink.unknown-field-typo=true");

		runner.run(context -> {
			assertThat(context).hasFailed();
			assertThat(context.getStartupFailure().getMessage()).contains("apilink");
		});
	}

	@Test
	void validatesDefaultHeadersPerServiceOverridesAliasesAndResponseProjections() {
		ApiLinkProperties base = staticOnlyProperties();
		ApiLinkProperties.ServiceConfig inv = base.services().get("inventory");

		// 1. Valid Phase 3 service configuration passes
		ApiLinkProperties valid = withService(base, "inventory",
				new ApiLinkProperties.ServiceConfig(inv.specPath(), inv.specSha256(), inv.baseUrl(), inv.allowedHosts(),
						3000, 15000, inv.auth(),
						new ApiLinkProperties.ExposeConfig(List.of("repos/get"), List.of(), List.of(),
								List.of(new ApiLinkProperties.ToolNameAlias("repos/get", "getRepo")),
								Map.of("inventory__getRepo", new ApiLinkProperties.ResponseProjectionConfig(
										List.of("items[].id", "[].status", "customer.address.city"), List.of()))),
						Map.of("Accept", "application/vnd.github+json", "X-Api-Version", "2022-11-28"), 32_768,
						new ApiLinkProperties.ServiceRateLimitOverride(120, 10, 60),
						new ApiLinkProperties.ServicePiiRedactionOverride(List.of("taxId"),
								Map.of("customerCode", "CUST-[0-9]{8}"))));
		assertThatCode(() -> validator(valid).validateCore()).doesNotThrowAnyException();
		// default-headers values must be redacted in ServiceConfig.toString()
		assertThat(valid.services().get("inventory").toString()).contains("defaultHeaderNames=[Accept, X-Api-Version]")
			.doesNotContain("application/vnd.github+json")
			.doesNotContain("2022-11-28");

		// 2. default-headers rejects Accept-Encoding, Authorization, static auth header
		// collision, and CRLF
		for (Map<String, String> badHeaders : List.of(Map.of("Accept-Encoding", "gzip"),
				Map.of("Authorization", "Bearer nope"), Map.of("X-Forwarded-For", "1.2.3.4"),
				Map.of("X-Custom", "bad\r\nEvil: 1"))) {
			ApiLinkProperties bad = withService(base, "inventory",
					new ApiLinkProperties.ServiceConfig(inv.specPath(), inv.specSha256(), inv.baseUrl(),
							inv.allowedHosts(), 3000, 15000, inv.auth(), inv.expose(), badHeaders, null, null, null));
			assertThatThrownBy(() -> validator(bad).validateCore()).isInstanceOf(IllegalStateException.class)
				.hasMessageContaining("default-headers");
		}

		// 3. Per-service merged effectiveRateLimit writePerHour < writePerMinute rejected
		ApiLinkProperties badRateLimit = withService(base, "inventory",
				new ApiLinkProperties.ServiceConfig(inv.specPath(), inv.specSha256(), inv.baseUrl(), inv.allowedHosts(),
						3000, 15000, inv.auth(), inv.expose(), Map.of(), null,
						new ApiLinkProperties.ServiceRateLimitOverride(null, 50, null), // default
																						// writePerHour
																						// is
																						// 30
																						// <
																						// 50!
						null));
		assertThatThrownBy(() -> validator(badRateLimit).validateCore()).isInstanceOf(IllegalStateException.class)
			.hasMessageContaining("effective per-instance-write-per-hour");

		// 4. Per-service max-response-return-bytes out of bounds rejected
		ApiLinkProperties badReturnBytes = withService(base, "inventory",
				new ApiLinkProperties.ServiceConfig(inv.specPath(), inv.specSha256(), inv.baseUrl(), inv.allowedHosts(),
						3000, 15000, inv.auth(), inv.expose(), Map.of(), 65_536, null, null));
		assertThatThrownBy(() -> validator(badReturnBytes).validateCore()).isInstanceOf(IllegalStateException.class)
			.hasMessageContaining("max-response-return-bytes");

		// 5. Per-service invalid RE2J and blank extra-field-names rejected
		ApiLinkProperties badPii = withService(base, "inventory",
				new ApiLinkProperties.ServiceConfig(inv.specPath(), inv.specSha256(), inv.baseUrl(), inv.allowedHosts(),
						3000, 15000, inv.auth(), inv.expose(), Map.of(), null, null,
						new ApiLinkProperties.ServicePiiRedactionOverride(List.of(" "), Map.of("bad", "[unclosed("))));
		assertThatThrownBy(() -> validator(badPii).validateCore()).isInstanceOf(IllegalStateException.class)
			.hasMessageContaining("extra-field-names[0]")
			.hasMessageContaining("not a valid RE2J pattern");

		// 6. Duplicate ToolNameAlias selector/alias, '__' in alias, and >64-char full
		// tool name rejected
		ApiLinkProperties badAliases = withService(base, "inventory",
				new ApiLinkProperties.ServiceConfig(inv.specPath(), inv.specSha256(), inv.baseUrl(), inv.allowedHosts(),
						3000, 15000, inv.auth(),
						new ApiLinkProperties.ExposeConfig(List.of("a", "b"), List.of(), List.of(),
								List.of(new ApiLinkProperties.ToolNameAlias("a", "bad__name"),
										new ApiLinkProperties.ToolNameAlias("a", "a".repeat(60))),
								Map.of())));
		assertThatThrownBy(() -> validator(badAliases).validateCore()).isInstanceOf(IllegalStateException.class)
			.hasMessageContaining("must not contain '__'")
			.hasMessageContaining("is duplicated")
			.hasMessageContaining("exceeding 64 chars");

		// 7. Response projections: both include+exclude, empty, trailing [], bare [], and
		// depth > 16 rejected
		ApiLinkProperties bothIncludeExclude = withService(base, "inventory", new ApiLinkProperties.ServiceConfig(
				inv.specPath(), inv.specSha256(), inv.baseUrl(), inv.allowedHosts(), 3000, 15000, inv.auth(),
				new ApiLinkProperties.ExposeConfig(List.of("listOrders"), List.of(), List.of(), List.of(),
						Map.of("inventory__listOrders",
								new ApiLinkProperties.ResponseProjectionConfig(List.of("id"), List.of("secret"))))));
		assertThatThrownBy(() -> validator(bothIncludeExclude).validateCore()).isInstanceOf(IllegalStateException.class)
			.hasMessageContaining("must not specify both include-fields and exclude-fields");

		ApiLinkProperties badPaths = withService(base, "inventory",
				new ApiLinkProperties.ServiceConfig(inv.specPath(), inv.specSha256(), inv.baseUrl(), inv.allowedHosts(),
						3000, 15000, inv.auth(),
						new ApiLinkProperties.ExposeConfig(List.of("listOrders"), List.of(), List.of(), List.of(),
								Map.of("inventory__listOrders", new ApiLinkProperties.ResponseProjectionConfig(
										List.of("items[]", "[]", "a.b.c.d.e.f.g.h.i.j.k.l.m.n.o.p.q"), List.of())))));
		assertThatThrownBy(() -> validator(badPaths).validateCore()).isInstanceOf(IllegalStateException.class)
			.hasMessageContaining("items[]")
			.hasMessageContaining("[]")
			.hasMessageContaining("maximum projection depth of 16");
	}

	@Test
	void bindsAllPhase3ServiceAndExposeConfigurationPropertiesViaSpringBootBinder() {
		ApplicationContextRunner runner = new ApplicationContextRunner()
			.withUserConfiguration(PropertiesBindingTestConfig.class)
			.withPropertyValues("apilink.schema-version=1", "apilink.security.mcp-bearer-tokens[0]=" + MCP_TOKEN,
					"apilink.security.admin-bearer-tokens[0]=" + ADMIN_TOKEN,
					"apilink.services.github.spec-path=classpath:specs/local-mock-commerce-oas30.yaml",
					"apilink.services.github.spec-sha256=" + VALID_SHA256,
					"apilink.services.github.base-url=https://api.github.com",
					"apilink.services.github.allowed-hosts[0]=api.github.com",
					"apilink.services.github.default-headers.Accept=application/vnd.github+json",
					"apilink.services.github.default-headers.X-GitHub-Api-Version=2022-11-28",
					"apilink.services.github.max-response-return-bytes=32768",
					"apilink.services.github.rate-limit.per-instance-read-per-minute=120",
					"apilink.services.github.rate-limit.per-instance-write-per-minute=10",
					"apilink.services.github.rate-limit.per-instance-write-per-hour=60",
					"apilink.services.github.pii-redaction.extra-field-names[0]=taxId",
					"apilink.services.github.pii-redaction.extra-custom-re2j-patterns.customerCode=CUST-[0-9]{8}",
					"apilink.services.github.auth.type=static-header",
					"apilink.services.github.auth.header-name=Authorization",
					"apilink.services.github.auth.header-prefix=Bearer ",
					"apilink.services.github.auth.value=ghp_dummy_token",
					"apilink.services.github.expose.operation-ids[0]=repos/get",
					"apilink.services.github.expose.tool-name-aliases[0].selector=repos/get",
					"apilink.services.github.expose.tool-name-aliases[0].alias=getRepo",
					"apilink.services.github.expose.response-projections.github__getRepo.include-fields[0]=id",
					"apilink.services.github.expose.response-projections.github__getRepo.include-fields[1]=items[].name");

		runner.run(context -> {
			assertThat(context).hasNotFailed();
			ApiLinkProperties bound = context.getBean(ApiLinkProperties.class);
			ApiLinkProperties.ServiceConfig gh = bound.services().get("github");
			assertThat(gh).isNotNull();
			assertThat(gh.defaultHeaders()).containsEntry("Accept", "application/vnd.github+json")
				.containsEntry("X-GitHub-Api-Version", "2022-11-28");
			assertThat(gh.maxResponseReturnBytes()).isEqualTo(32_768);
			assertThat(gh.rateLimit().perInstanceReadPerMinute()).isEqualTo(120);
			assertThat(gh.rateLimit().perInstanceWritePerMinute()).isEqualTo(10);
			assertThat(gh.rateLimit().perInstanceWritePerHour()).isEqualTo(60);
			assertThat(gh.piiRedaction().extraFieldNames()).containsExactly("taxId");
			assertThat(gh.piiRedaction().extraCustomRe2jPatterns()).containsEntry("customerCode", "CUST-[0-9]{8}");
			assertThat(gh.expose().toolNameAliases())
				.containsExactly(new ApiLinkProperties.ToolNameAlias("repos/get", "getRepo"));
			assertThat(gh.expose().responseProjections().get("github__getRepo").includeFields()).containsExactly("id",
					"items[].name");
			assertThatCode(() -> validator(bound).validateCore()).doesNotThrowAnyException();
		});
	}

	@Test
	void redactsSecretsInToStringRepresentations() {
		ApiLinkProperties props = oauthEnabledProperties();
		assertThat(props.security().toString()).doesNotContain(MCP_TOKEN).doesNotContain(ADMIN_TOKEN);
		assertThat(props.oauth().toString()).doesNotContain(AES_KEY_32);
		assertThat(props.services().get("shop").auth().toString()).doesNotContain("shop-secret-value");

		CredentialProvider.ResolvedCredential cred = new CredentialProvider.ResolvedCredential("Authorization",
				"Bearer super-secret-access-token", OptionalLong.of(3L));
		assertThat(cred.toString()).doesNotContain("super-secret-access-token").contains("[REDACTED]");
	}

	@Test
	void auditLoggerRecordsExpectedMicrometerMetricsWithBoundedUnknownToolTag() {
		SimpleMeterRegistry registry = new SimpleMeterRegistry();
		AuditLogger auditLogger = new AuditLogger(registry);
		ExecutionContext ctx = new ExecutionContext("default", "MCP_CLIENT", "runtime-token", "corr-1", "mcp-1",
				"req-1");

		ch.qos.logback.classic.Logger auditLog = (ch.qos.logback.classic.Logger) org.slf4j.LoggerFactory
			.getLogger(AuditLogger.class);
		ch.qos.logback.core.read.ListAppender<ch.qos.logback.classic.spi.ILoggingEvent> appender = new ch.qos.logback.core.read.ListAppender<>();
		appender.start();
		auditLog.addAppender(appender);
		try {
			auditLogger.logToolResult(ctx, "shop", "shop__listOrders", "/orders", ActionType.READ, "GET", "ALLOWED",
					"up-1", 200, 42L, 30L, 2, false, 512);
			auditLogger.logToolDenied(ctx, "", "untrusted-attacker-tool-name", "", "POST", "UNKNOWN_TOOL", 3L, false);
			auditLogger.logOAuthReauthRequired("default", "shop", "invalid_grant");
			auditLogger.logOAuthRefreshFailed("default", "shop", "db_timeout", true);
			auditLogger.logAuthRejected("/mcp", 401, "INVALID_MCP_TOKEN", "corr-auth-1");
			auditLogger.logAuthRejected("/mcp", 403, "UNBOUNDED_CUSTOM_REASON", "corr-auth-2");
			auditLogger.logOAuthKeysRotated("v2", 3, 1, 0, "corr-rot-1");

			assertThat(registry.get(AuditLogger.METRIC_TOOL_CALLS)
				.tag("tool", "shop__listOrders")
				.tag("method", "GET")
				.tag("outcome", "ALLOWED")
				.counter()
				.count()).isEqualTo(1.0);
			assertThat(registry.get(AuditLogger.METRIC_TOOL_CALLS)
				.tag("tool", "_unknown")
				.tag("outcome", "UNKNOWN_TOOL")
				.counter()
				.count()).isEqualTo(1.0);
			assertThat(
					registry.get(AuditLogger.METRIC_PII_REDACTIONS).tag("tool", "shop__listOrders").counter().count())
				.isEqualTo(2.0);
			assertThat(registry.get(AuditLogger.METRIC_TOOL_DURATION).tag("tool", "shop__listOrders").timer().count())
				.isEqualTo(1L);
			assertThat(
					registry.get(AuditLogger.METRIC_UPSTREAM_DURATION).tag("tool", "shop__listOrders").timer().count())
				.isEqualTo(1L);
			assertThat(registry.get(AuditLogger.METRIC_OAUTH_REAUTH_REQUIRED).tag("service", "shop").counter().count())
				.isEqualTo(1.0);
			assertThat(registry.get(AuditLogger.METRIC_OAUTH_REFRESH_PERSIST_FAILURES)
				.tag("service", "shop")
				.counter()
				.count()).isEqualTo(1.0);
			assertThat(registry.get(AuditLogger.METRIC_AUTH_REJECTED)
				.tag("reason", "INVALID_MCP_TOKEN")
				.tag("status", "401")
				.counter()
				.count()).isEqualTo(1.0);
			assertThat(registry.get(AuditLogger.METRIC_AUTH_REJECTED)
				.tag("reason", "_unknown")
				.tag("status", "403")
				.counter()
				.count()).isEqualTo(1.0);

			assertThat(appender.list)
				.filteredOn(e -> e.getKeyValuePairs() != null && e.getKeyValuePairs()
					.stream()
					.anyMatch(kv -> "event_type".equals(kv.key) && AuditLogger.EVENT_AUTH_REJECTED.equals(kv.value)))
				.hasSize(2)
				.allSatisfy(event -> {
					assertThat(event.getKeyValuePairs())
						.anyMatch(kv -> "request_path".equals(kv.key) && "/mcp".equals(kv.value))
						.anyMatch(kv -> "http_status".equals(kv.key))
						.noneMatch(kv -> "path_template".equals(kv.key))
						.noneMatch(kv -> "upstream_status".equals(kv.key));
				});

			assertThat(appender.list).anySatisfy(event -> assertThat(event.getKeyValuePairs())
				.anyMatch(kv -> "event_type".equals(kv.key) && AuditLogger.EVENT_OAUTH_KEYS_ROTATED.equals(kv.value))
				.anyMatch(kv -> "active_key_id".equals(kv.key) && "v2".equals(kv.value))
				.anyMatch(kv -> "rotated_count".equals(kv.key) && Integer.valueOf(3).equals(kv.value)));
		}
		finally {
			auditLog.detachAppender(appender);
		}
	}

	@Configuration(proxyBeanMethods = false)
	@EnableConfigurationProperties(ApiLinkProperties.class)
	static class PropertiesBindingTestConfig {

	}

	private static ApiLinkConfigValidator validator(ApiLinkProperties props) {
		return new ApiLinkConfigValidator(props, new MockEnvironment());
	}

	private static ApiLinkProperties staticOnlyProperties() {
		ApiLinkProperties.ServiceConfig inventory = new ApiLinkProperties.ServiceConfig(
				"classpath:specs/local-mock-commerce-oas30.yaml", VALID_SHA256, "https://api.inventory.example.com",
				List.of("api.inventory.example.com"), 3000, 15000,
				new ApiLinkProperties.AuthConfig("static-header", null, null, null, null, null, null, null, null, null,
						null, null, "Authorization", "Bearer ", "static-secret-value"),
				new ApiLinkProperties.ExposeConfig(List.of("listOrders"), List.of(), List.of()));

		return new ApiLinkProperties(1,
				new ApiLinkProperties.SecurityProperties(List.of(MCP_TOKEN), List.of(ADMIN_TOKEN), 65536, List.of()),
				new ApiLinkProperties.OAuthProperties(false, "", 300, 30, "v1", Map.of("v1", "")),
				ApiLinkProperties.DefaultsProperties.standard(), Map.of("inventory", inventory));
	}

	private static ApiLinkProperties oauthEnabledProperties() {
		ApiLinkProperties.ServiceConfig shop = new ApiLinkProperties.ServiceConfig(
				"classpath:specs/local-mock-commerce-oas30.yaml", VALID_SHA256, "https://api.shop.example.com",
				List.of("api.shop.example.com", "auth.shop.example.com"), 3000, 15000,
				new ApiLinkProperties.AuthConfig("oauth2-authorization-code",
						"https://auth.shop.example.com/oauth/authorize", "https://auth.shop.example.com/oauth/token",
						"shop-client-id", "shop-secret-value", "client_secret_basic", List.of("orders.read"), " ", true,
						60, Map.of(), Map.of(), null, null, null),
				new ApiLinkProperties.ExposeConfig(List.of("listOrders"), List.of(), List.of()));

		return new ApiLinkProperties(1,
				new ApiLinkProperties.SecurityProperties(List.of(MCP_TOKEN), List.of(ADMIN_TOKEN), 65536, List.of()),
				new ApiLinkProperties.OAuthProperties(true, "https://apilink.example.com", 300, 30, "v1",
						Map.of("v1", AES_KEY_32)),
				ApiLinkProperties.DefaultsProperties.standard(), Map.of("shop", shop));
	}

	private static ApiLinkProperties withReturnBytes(ApiLinkProperties base, int returnBytes) {
		ApiLinkProperties.DefaultsProperties d = base.defaults();
		return new ApiLinkProperties(base.schemaVersion(), base.security(), base.oauth(),
				new ApiLinkProperties.DefaultsProperties(d.maxToolsPerService(), d.maxDescriptionChars(),
						d.connectTimeoutMs(), d.readTimeoutMs(), d.maxResponseReadBytes(), returnBytes, d.rateLimit(),
						d.piiRedaction(), d.audit()),
				base.services());
	}

	private static ApiLinkProperties withPii(ApiLinkProperties base, ApiLinkProperties.PiiRedactionProperties pii) {
		ApiLinkProperties.DefaultsProperties d = base.defaults();
		return new ApiLinkProperties(base.schemaVersion(), base.security(), base.oauth(),
				new ApiLinkProperties.DefaultsProperties(d.maxToolsPerService(), d.maxDescriptionChars(),
						d.connectTimeoutMs(), d.readTimeoutMs(), d.maxResponseReadBytes(), d.maxResponseReturnBytes(),
						d.rateLimit(), pii, d.audit()),
				base.services());
	}

	@Test
	void rejectsOutOfRangeKeepAliveIntervalHours() {
		ApiLinkProperties.AuthConfig lowAuth = new ApiLinkProperties.AuthConfig("oauth2-authorization-code",
				"https://auth.shop.example.com/oauth/authorize", "https://auth.shop.example.com/oauth/token",
				"client-id", "client-secret", "client_secret_basic", List.of("orders.read"), " ", true, 60, Map.of(),
				Map.of(), null, null, null, true, 0);
		ApiLinkProperties.AuthConfig highAuth = new ApiLinkProperties.AuthConfig("oauth2-authorization-code",
				"https://auth.shop.example.com/oauth/authorize", "https://auth.shop.example.com/oauth/token",
				"client-id", "client-secret", "client_secret_basic", List.of("orders.read"), " ", true, 60, Map.of(),
				Map.of(), null, null, null, true, 721);
		ApiLinkProperties base = oauthEnabledProperties();
		ApiLinkProperties.ServiceConfig orig = base.services().get("shop");
		ApiLinkProperties.ServiceConfig lowService = new ApiLinkProperties.ServiceConfig(orig.specPath(),
				orig.specSha256(), orig.baseUrl(), orig.allowedHosts(), orig.connectTimeoutMs(), orig.readTimeoutMs(),
				lowAuth, orig.expose());
		ApiLinkProperties.ServiceConfig highService = new ApiLinkProperties.ServiceConfig(orig.specPath(),
				orig.specSha256(), orig.baseUrl(), orig.allowedHosts(), orig.connectTimeoutMs(), orig.readTimeoutMs(),
				highAuth, orig.expose());

		assertThatThrownBy(() -> validator(withService(base, "shop", lowService)).validateCore())
			.hasMessageContaining("keep-alive-interval-hours");
		assertThatThrownBy(() -> validator(withService(base, "shop", highService)).validateCore())
			.hasMessageContaining("keep-alive-interval-hours");
	}

	private static ApiLinkProperties withService(ApiLinkProperties base, String id,
			ApiLinkProperties.ServiceConfig service) {
		return new ApiLinkProperties(base.schemaVersion(), base.security(), base.oauth(), base.defaults(),
				Map.of(id, service));
	}

	@Test
	void rejectsInvalidDefaultsPiiFieldsAndServiceOverrides() {
		ApiLinkProperties badDefaults = new ApiLinkProperties(0,
				new ApiLinkProperties.SecurityProperties(List.of("m".repeat(32)), List.of("a".repeat(32)), 65536,
						List.of()),
				new ApiLinkProperties.OAuthProperties(true, "https://apilink.example.com", 300, 30, "", Map.of()),
				new ApiLinkProperties.DefaultsProperties(0, 0, 0, 0, 100, 200,
						new ApiLinkProperties.RateLimitProperties(0, 10, 5),
						new ApiLinkProperties.PiiRedactionProperties(true, " ", List.of(" "), List.of(" "),
								List.of("unknown_pattern"), Map.of("", "a", "empty", " ", "bad", "[unclosed")),
						new ApiLinkProperties.AuditProperties(false)),
				Map.of());

		List<String> violations = validator(badDefaults).collectCoreViolations();
		assertThat(violations).anyMatch(v -> v.contains("schema-version"))
			.anyMatch(v -> v.contains("max-tools-per-service"))
			.anyMatch(v -> v.contains("max-description-chars"))
			.anyMatch(v -> v.contains("connect-timeout-ms"))
			.anyMatch(v -> v.contains("read-timeout-ms"))
			.anyMatch(v -> v.contains("max-response-return-bytes"))
			.anyMatch(v -> v.contains("per-instance-read-per-minute"))
			.anyMatch(v -> v.contains("per-instance-write-per-hour"))
			.anyMatch(v -> v.contains("mask must not be blank"))
			.anyMatch(v -> v.contains("field-names[0]"))
			.anyMatch(v -> v.contains("exclude-field-names[0]"))
			.anyMatch(v -> v.contains("unknown_pattern"))
			.anyMatch(v -> v.contains("blank pattern name"))
			.anyMatch(v -> v.contains("empty must not be blank"))
			.anyMatch(v -> v.contains("not a valid RE2J pattern"))
			.anyMatch(v -> v.contains("active-key-id"))
			.anyMatch(v -> v.contains("encryption-keys"));
	}

	@Test
	void rejectsInvalidOAuthKeyRingEntriesAndServiceAuthMismatches() {
		ApiLinkProperties badKeys = new ApiLinkProperties(1,
				new ApiLinkProperties.SecurityProperties(List.of("m".repeat(32)), List.of("a".repeat(32)), 65536,
						List.of()),
				new ApiLinkProperties.OAuthProperties(true, "https://apilink.example.com", 300, 30, "v1",
						Map.of("", "x", "blank", " ", "badb64", "%%%not-b64%%%")),
				ApiLinkProperties.DefaultsProperties.standard(), Map.of());
		List<String> keyViolations = validator(badKeys).collectCoreViolations();
		assertThat(keyViolations).anyMatch(v -> v.contains("not present"))
			.anyMatch(v -> v.contains("blank key id"))
			.anyMatch(v -> v.contains("must not be blank"))
			.anyMatch(v -> v.contains("not valid Base64"));

		ApiLinkProperties.ServiceConfig badService = new ApiLinkProperties.ServiceConfig(" ", "badsha", "not-a-uri",
				List.of(), 0, 0,
				new ApiLinkProperties.AuthConfig("unsupported-type", null, null, null, null, null, List.of(), null,
						null, null, Map.of(), Map.of(), null, null, null),
				new ApiLinkProperties.ExposeConfig(List.of(" "), List.of(), List.of(),
						List.of(new ApiLinkProperties.ToolNameAlias(" ", " "),
								new ApiLinkProperties.ToolNameAlias("op1", "bad__alias"),
								new ApiLinkProperties.ToolNameAlias("op1", "a".repeat(65))),
						Map.of(" ", new ApiLinkProperties.ResponseProjectionConfig(List.of("id"), List.of()), "badProj",
								new ApiLinkProperties.ResponseProjectionConfig(List.of("id"), List.of("other")))));
		ApiLinkProperties svcProps = new ApiLinkProperties(1,
				new ApiLinkProperties.SecurityProperties(List.of("m".repeat(32)), List.of("a".repeat(32)), 65536,
						List.of()),
				new ApiLinkProperties.OAuthProperties(false, "", 300, 30, "v1", Map.of()),
				ApiLinkProperties.DefaultsProperties.standard(), Map.of("bad__id", badService));
		List<String> svcViolations = validator(svcProps).collectCoreViolations();
		assertThat(svcViolations).anyMatch(v -> v.contains("serviceId"))
			.anyMatch(v -> v.contains("spec-path"))
			.anyMatch(v -> v.contains("spec-sha256"))
			.anyMatch(v -> v.contains("allowed-hosts"))
			.anyMatch(v -> v.contains("connect-timeout-ms"))
			.anyMatch(v -> v.contains("read-timeout-ms"))
			.anyMatch(v -> v.contains("unsupported"))
			.anyMatch(v -> v.contains("operation-ids[0]"))
			.anyMatch(v -> v.contains("selector must not be blank"))
			.anyMatch(v -> v.contains("must not contain '__'"))
			.anyMatch(v -> v.contains("must not specify both"));
	}

	@Test
	void rejectsServiceMixingAuthFieldsAndDuplicateAliases() {
		ApiLinkProperties.ServiceConfig badAuth = new ApiLinkProperties.ServiceConfig(
				"classpath:specs/local-mock-commerce-oas30.yaml", "a".repeat(64), "https://api.shop.example.com",
				List.of("api.shop.example.com", " "), null, null,
				new ApiLinkProperties.AuthConfig("oauth2-client-credentials", "https://api.shop.example.com/auth",
						"https://api.shop.example.com/token", "", "", "invalid_method", List.of(), " ", true, -1,
						Map.of("x", "1"), Map.of(), "X-Key", "Bearer ", "val"),
				new ApiLinkProperties.ExposeConfig(List.of("op1"), List.of(), List.of(),
						List.of(new ApiLinkProperties.ToolNameAlias("op1", "dup"),
								new ApiLinkProperties.ToolNameAlias("op1", "dup")),
						Map.of("shop__op1", new ApiLinkProperties.ResponseProjectionConfig(List.of(), List.of()))),
				Map.of("bad header", "v", "Host", "evil", "X-Bad", "a\r\nb"), null,
				new ApiLinkProperties.ServiceRateLimitOverride(0, 0, 0),
				new ApiLinkProperties.ServicePiiRedactionOverride(List.of(" "), Map.of("x", "[bad")));
		ApiLinkProperties props = new ApiLinkProperties(1,
				new ApiLinkProperties.SecurityProperties(List.of("m".repeat(32)), List.of("a".repeat(32)), 65536,
						List.of()),
				new ApiLinkProperties.OAuthProperties(false, "", 300, 30, "v1", Map.of()),
				ApiLinkProperties.DefaultsProperties.standard(), Map.of("shop", badAuth));
		List<String> violations = validator(props).collectCoreViolations();
		assertThat(violations).anyMatch(v -> v.contains("client-id"))
			.anyMatch(v -> v.contains("client-auth-method"))
			.anyMatch(v -> v.contains("refresh-skew-seconds"))
			.anyMatch(v -> v.contains("must not mix"))
			.anyMatch(v -> v.contains("is duplicated"))
			.anyMatch(v -> v.contains("either non-empty"))
			.anyMatch(v -> v.contains("invalid HTTP header name"))
			.anyMatch(v -> v.contains("forbidden or auth-colliding"))
			.anyMatch(v -> v.contains("illegal control characters"))
			.anyMatch(v -> v.contains("extra-field-names[0]"))
			.anyMatch(v -> v.contains("not a valid RE2J pattern"));
	}

}
