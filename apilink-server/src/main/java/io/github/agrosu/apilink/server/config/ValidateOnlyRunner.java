package io.github.agrosu.apilink.server.config;

import java.io.PrintStream;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.function.Function;

import com.networknt.schema.SchemaRegistry;
import io.github.agrosu.apilink.config.ApiLinkConfigValidator;
import io.github.agrosu.apilink.config.ApiLinkProperties;
import io.github.agrosu.apilink.connector.openapi.OpenApiCatalogLoader;
import io.github.agrosu.apilink.connector.openapi.OpenApiOperationSpec;
import io.github.agrosu.apilink.gateway.PiiRedactor;
import io.github.agrosu.apilink.gateway.ResponseProjector;
import io.github.agrosu.apilink.gateway.ToolInvocationPipeline;
import io.github.agrosu.apilink.oauth.AesGcmKeyRingTokenCipher;
import org.springframework.boot.Banner;
import org.springframework.boot.WebApplicationType;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.context.annotation.Configuration;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

public final class ValidateOnlyRunner {

	private static final String CLI_PREFIX = "--apilink.validate-only=";

	private static final String CLI_CAMEL_PREFIX = "--apilink.validateOnly=";

	private static final String SYS_PROP_KEY = "apilink.validate-only";

	private static final String SYS_PROP_CAMEL_KEY = "apilink.validateOnly";

	private static final String ENV_KEY = "APILINK_VALIDATE_ONLY";

	private ValidateOnlyRunner() {
	}

	public static boolean isValidateOnlyRequested(String[] args) {
		return isValidateOnlyRequested(args, System::getProperty, System::getenv);
	}

	static boolean isValidateOnlyRequested(String[] args, Function<String, String> systemPropertyLookup,
			Function<String, String> envLookup) {
		Boolean fromCli = checkCliArgs(args);
		if (fromCli != null) {
			return fromCli;
		}
		String sysProp = systemPropertyLookup.apply(SYS_PROP_KEY);
		if (sysProp != null && !sysProp.isBlank()) {
			return isTruthy(sysProp);
		}
		String sysPropCamel = systemPropertyLookup.apply(SYS_PROP_CAMEL_KEY);
		if (sysPropCamel != null && !sysPropCamel.isBlank()) {
			return isTruthy(sysPropCamel);
		}
		String envVal = envLookup.apply(ENV_KEY);
		return envVal != null && isTruthy(envVal);
	}

	private static Boolean checkCliArgs(String[] args) {
		if (args == null) {
			return null;
		}
		for (String arg : args) {
			if (arg == null) {
				continue;
			}
			if (arg.startsWith(CLI_PREFIX)) {
				return isTruthy(arg.substring(CLI_PREFIX.length()));
			}
			if (arg.startsWith(CLI_CAMEL_PREFIX)) {
				return isTruthy(arg.substring(CLI_CAMEL_PREFIX.length()));
			}
			if ("--apilink.validate-only".equals(arg) || "--apilink.validateOnly".equals(arg)) {
				return Boolean.TRUE;
			}
		}
		return null;
	}

	public static int run(String[] args, PrintStream out, PrintStream err) {
		Objects.requireNonNull(out, "out must not be null");
		Objects.requireNonNull(err, "err must not be null");
		String[] safeArgs = args == null ? new String[0] : args;

		SpringApplicationBuilder builder = new SpringApplicationBuilder(ValidateOnlyConfiguration.class)
			.web(WebApplicationType.NONE)
			.bannerMode(Banner.Mode.OFF)
			.logStartupInfo(false)
			.registerShutdownHook(false)
			.properties("logging.level.root=OFF", "spring.main.banner-mode=off", "spring.main.log-startup-info=false");

		try (ConfigurableApplicationContext ctx = builder.run(safeArgs)) {
			ApiLinkProperties properties = ctx.getBean(ApiLinkProperties.class);
			return validateAll(properties, ctx, out, err);
		}
		catch (Throwable ex) {
			err.println("INVALID ApiLink configuration:");
			err.println(" - " + extractActionableError(ex));
			return 1;
		}
	}

	private static int validateAll(ApiLinkProperties properties, ConfigurableApplicationContext ctx, PrintStream out,
			PrintStream err) {
		List<String> violations = new ArrayList<>();
		validateCoreAndServerConfig(properties, ctx, violations);

		List<Map.Entry<String, ApiLinkProperties.ServiceConfig>> sortedServices = properties.services()
			.entrySet()
			.stream()
			.sorted(Comparator.comparing(Map.Entry::getKey))
			.toList();
		Map<String, List<OpenApiOperationSpec>> compiledByService = compileConfiguredServices(properties, ctx,
				sortedServices, violations);

		validatePolicyCompilers(properties, violations);
		validateCompiledJsonSchemas(compiledByService, violations);
		validateOAuthKeyRing(properties, violations);

		if (!violations.isEmpty()) {
			printViolations(err, violations);
			return 1;
		}
		printValidSummary(out, properties, sortedServices, compiledByService);
		return 0;
	}

	private static void validateCoreAndServerConfig(ApiLinkProperties properties, ConfigurableApplicationContext ctx,
			List<String> violations) {
		try {
			new ApiLinkConfigValidator(properties, ctx.getEnvironment()).validateCore();
		}
		catch (RuntimeException ex) {
			violations.add(ex.getMessage());
		}
		try {
			new ServerEdgeConfigValidator(properties, ctx.getEnvironment()).validateServerEdge();
		}
		catch (RuntimeException ex) {
			violations.add(ex.getMessage());
		}
	}

	private static Map<String, List<OpenApiOperationSpec>> compileConfiguredServices(ApiLinkProperties properties,
			ConfigurableApplicationContext ctx, List<Map.Entry<String, ApiLinkProperties.ServiceConfig>> sortedServices,
			List<String> violations) {
		OpenApiCatalogLoader catalogLoader = new OpenApiCatalogLoader(properties, ctx);
		Map<String, List<OpenApiOperationSpec>> compiledByService = new LinkedHashMap<>();
		Map<String, String> seenToolOwners = new LinkedHashMap<>();

		for (Map.Entry<String, ApiLinkProperties.ServiceConfig> entry : sortedServices) {
			String serviceId = entry.getKey();
			ApiLinkProperties.ServiceConfig service = entry.getValue();
			if (service == null) {
				continue;
			}
			try {
				List<OpenApiOperationSpec> sortedOps = catalogLoader.compileService(serviceId, service)
					.values()
					.stream()
					.sorted(Comparator.comparing(OpenApiOperationSpec::toolName))
					.toList();
				registerUniqueToolOwners(serviceId, sortedOps, seenToolOwners, violations);
				compiledByService.put(serviceId, sortedOps);
			}
			catch (RuntimeException ex) {
				violations.add("service '" + serviceId + "': " + extractActionableError(ex));
			}
		}
		return compiledByService;
	}

	private static void registerUniqueToolOwners(String serviceId, List<OpenApiOperationSpec> sortedOps,
			Map<String, String> seenToolOwners, List<String> violations) {
		for (OpenApiOperationSpec op : sortedOps) {
			if (seenToolOwners.containsKey(op.toolName())) {
				violations.add("Duplicate compiled MCP tool name '" + op.toolName() + "' across services '"
						+ seenToolOwners.get(op.toolName()) + "' and '" + serviceId + "'");
			}
			else {
				seenToolOwners.put(op.toolName(), serviceId);
			}
		}
	}

	private static void validatePolicyCompilers(ApiLinkProperties properties, List<String> violations) {
		try {
			new PiiRedactor(properties);
		}
		catch (RuntimeException ex) {
			violations.add("pii-redaction compilation failed: " + extractActionableError(ex));
		}
		try {
			new ResponseProjector(properties);
		}
		catch (RuntimeException ex) {
			violations.add("response-projections compilation failed: " + extractActionableError(ex));
		}
	}

	private static void validateCompiledJsonSchemas(Map<String, List<OpenApiOperationSpec>> compiledByService,
			List<String> violations) {
		JsonMapper jsonMapper = JsonMapper.builder().build();
		SchemaRegistry schemaRegistry = SchemaRegistry.withDialect(ToolInvocationPipeline.SCHEMA_DIALECT);
		for (List<OpenApiOperationSpec> ops : compiledByService.values()) {
			for (OpenApiOperationSpec op : ops) {
				try {
					JsonNode schemaNode = jsonMapper.valueToTree(op.inputJsonSchema());
					schemaRegistry.getSchema(schemaNode);
				}
				catch (RuntimeException ex) {
					violations.add("JSON Schema compilation failed for tool '" + op.toolName() + "': "
							+ extractActionableError(ex));
				}
			}
		}
	}

	private static void validateOAuthKeyRing(ApiLinkProperties properties, List<String> violations) {
		if (!properties.oauth().isEnabled()) {
			return;
		}
		try {
			new AesGcmKeyRingTokenCipher(properties);
		}
		catch (RuntimeException ex) {
			violations.add("oauth encryption-keys validation failed: " + extractActionableError(ex));
		}
	}

	private static void printViolations(PrintStream err, List<String> violations) {
		err.println("INVALID ApiLink configuration (" + violations.size() + " error(s)):");
		for (String violation : violations) {
			err.println(" - " + violation);
		}
	}

	private static void printValidSummary(PrintStream out, ApiLinkProperties properties,
			List<Map.Entry<String, ApiLinkProperties.ServiceConfig>> sortedServices,
			Map<String, List<OpenApiOperationSpec>> compiledByService) {
		int totalTools = compiledByService.values().stream().mapToInt(List::size).sum();
		out.println("VALID");
		out.println("schemaVersion=" + properties.schemaVersion() + " oauthEnabled=" + properties.oauth().isEnabled()
				+ " services=" + sortedServices.size() + " tools=" + totalTools);
		for (Map.Entry<String, ApiLinkProperties.ServiceConfig> entry : sortedServices) {
			String serviceId = entry.getKey();
			ApiLinkProperties.ServiceConfig service = entry.getValue();
			String authType = (service != null && service.auth() != null) ? service.auth().type() : "unknown";
			List<OpenApiOperationSpec> ops = compiledByService.getOrDefault(serviceId, List.of());
			out.println("service=" + serviceId + " authType=" + authType + " activeTools=" + ops.size());
			for (OpenApiOperationSpec op : ops) {
				out.println("  - " + op.toolName() + " (" + op.actionType() + " " + op.httpMethod() + " "
						+ op.pathTemplate() + ")");
			}
		}
	}

	private static boolean isTruthy(String raw) {
		if (raw == null) {
			return false;
		}
		String normalized = raw.trim().toLowerCase(Locale.ROOT);
		return "true".equals(normalized) || "yes".equals(normalized) || "1".equals(normalized);
	}

	private static String extractActionableError(Throwable ex) {
		Throwable cursor = ex;
		String best = ex.getMessage();
		while (cursor.getCause() != null && cursor.getCause() != cursor) {
			cursor = cursor.getCause();
			if (cursor.getMessage() != null && !cursor.getMessage().isBlank()) {
				best = cursor.getMessage();
			}
		}
		return (best == null || best.isBlank()) ? ex.getClass().getSimpleName() : best;
	}

	@Configuration(proxyBeanMethods = false)
	@EnableConfigurationProperties(ApiLinkProperties.class)
	static class ValidateOnlyConfiguration {

	}

}
