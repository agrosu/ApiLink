package org.arrowcast.apilink.config;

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
import org.arrowcast.apilink.connector.openapi.OpenApiCatalogLoader;
import org.arrowcast.apilink.connector.openapi.OpenApiOperationSpec;
import org.arrowcast.apilink.gateway.PiiRedactor;
import org.arrowcast.apilink.gateway.ResponseProjector;
import org.arrowcast.apilink.gateway.ToolInvocationPipeline;
import org.arrowcast.apilink.oauth.AesGcmKeyRingTokenCipher;
import org.springframework.boot.Banner;
import org.springframework.boot.WebApplicationType;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.context.annotation.Configuration;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * Bootless dry-run validation runner triggered by {@code --apilink.validate-only=true},
 * {@code -Dapilink.validate-only=true}, or {@code APILINK_VALIDATE_ONLY=true}.
 * Boots a minimal {@link WebApplicationType#NONE} context with zero WebMVC, Security,
 * MCP, JDBC, Flyway, or local mock server beans, aggregates validation errors across all
 * configured services, and prints a clean secret-free summary to {@code stdout} (exit {@code 0})
 * or collected violations to {@code stderr} (exit {@code 1}).
 */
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

    static boolean isValidateOnlyRequested(
            String[] args,
            Function<String, String> systemPropertyLookup,
            Function<String, String> envLookup
    ) {
        if (args != null) {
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
                    return true;
                }
            }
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

    public static int run(String[] args, PrintStream out, PrintStream err) {
        Objects.requireNonNull(out, "out must not be null");
        Objects.requireNonNull(err, "err must not be null");
        String[] safeArgs = args == null ? new String[0] : args;

        SpringApplicationBuilder builder = new SpringApplicationBuilder(ValidateOnlyConfiguration.class)
                .web(WebApplicationType.NONE)
                .bannerMode(Banner.Mode.OFF)
                .logStartupInfo(false)
                .registerShutdownHook(false)
                .properties(
                        "logging.level.root=OFF",
                        "spring.main.banner-mode=off",
                        "spring.main.log-startup-info=false"
                );

        try (ConfigurableApplicationContext ctx = builder.run(safeArgs)) {
            ApiLinkProperties properties = ctx.getBean(ApiLinkProperties.class);
            return validateAll(properties, ctx, out, err);
        } catch (Throwable ex) {
            err.println("INVALID ApiLink configuration:");
            err.println(" - " + extractActionableError(ex));
            return 1;
        }
    }

    private static int validateAll(
            ApiLinkProperties properties,
            ConfigurableApplicationContext ctx,
            PrintStream out,
            PrintStream err
    ) {
        List<String> violations = new ArrayList<>();

        // 1. Validate apilink.* configuration invariants
        try {
            new ApiLinkConfigValidator(properties, ctx.getEnvironment()).validate();
        } catch (RuntimeException ex) {
            violations.add(ex.getMessage());
        }

        // 2. Compile every configured service independently to aggregate errors across all services
        OpenApiCatalogLoader catalogLoader = new OpenApiCatalogLoader(properties, ctx);
        Map<String, List<OpenApiOperationSpec>> compiledByService = new LinkedHashMap<>();
        Map<String, String> seenToolOwners = new LinkedHashMap<>();

        List<Map.Entry<String, ApiLinkProperties.ServiceConfig>> sortedServices = properties.services().entrySet()
                .stream()
                .sorted(Comparator.comparing(Map.Entry::getKey))
                .toList();

        for (Map.Entry<String, ApiLinkProperties.ServiceConfig> entry : sortedServices) {
            String serviceId = entry.getKey();
            ApiLinkProperties.ServiceConfig service = entry.getValue();
            if (service == null) {
                continue;
            }
            try {
                Map<String, OpenApiOperationSpec> serviceOps = catalogLoader.compileService(serviceId, service);
                List<OpenApiOperationSpec> sortedOps = serviceOps.values().stream()
                        .sorted(Comparator.comparing(OpenApiOperationSpec::toolName))
                        .toList();
                for (OpenApiOperationSpec op : sortedOps) {
                    String existing = seenToolOwners.putIfAbsent(op.toolName(), serviceId);
                    if (existing != null) {
                        violations.add("Duplicate compiled MCP tool name '" + op.toolName()
                                + "' across services '" + existing + "' and '" + serviceId + "'");
                    }
                }
                compiledByService.put(serviceId, sortedOps);
            } catch (RuntimeException ex) {
                violations.add("service '" + serviceId + "': " + extractActionableError(ex));
            }
        }

        // 3. Compile PiiRedactor & ResponseProjector policies
        try {
            new PiiRedactor(properties);
        } catch (RuntimeException ex) {
            violations.add("pii-redaction compilation failed: " + extractActionableError(ex));
        }
        try {
            new ResponseProjector(properties);
        } catch (RuntimeException ex) {
            violations.add("response-projections compilation failed: " + extractActionableError(ex));
        }

        // 4. Compile Draft 2020-12 JSON Schemas matching ToolInvocationPipeline
        JsonMapper jsonMapper = JsonMapper.builder().build();
        SchemaRegistry schemaRegistry = SchemaRegistry.withDialect(ToolInvocationPipeline.SCHEMA_DIALECT);
        for (Map.Entry<String, List<OpenApiOperationSpec>> entry : compiledByService.entrySet()) {
            for (OpenApiOperationSpec op : entry.getValue()) {
                try {
                    JsonNode schemaNode = jsonMapper.valueToTree(op.inputJsonSchema());
                    schemaRegistry.getSchema(schemaNode);
                } catch (RuntimeException ex) {
                    violations.add("JSON Schema compilation failed for tool '" + op.toolName()
                            + "': " + extractActionableError(ex));
                }
            }
        }

        // 5. Verify AES-256-GCM key ring when OAuth vaulting is enabled
        if (properties.oauth().isEnabled()) {
            try {
                new AesGcmKeyRingTokenCipher(properties);
            } catch (RuntimeException ex) {
                violations.add("oauth encryption-keys validation failed: " + extractActionableError(ex));
            }
        }

        if (!violations.isEmpty()) {
            err.println("INVALID ApiLink configuration (" + violations.size() + " error(s)):");
            for (String violation : violations) {
                err.println(" - " + violation);
            }
            return 1;
        }

        int totalTools = compiledByService.values().stream().mapToInt(List::size).sum();
        out.println("VALID");
        out.println("schemaVersion=" + properties.schemaVersion()
                + " oauthEnabled=" + properties.oauth().isEnabled()
                + " services=" + sortedServices.size()
                + " tools=" + totalTools);
        for (Map.Entry<String, ApiLinkProperties.ServiceConfig> entry : sortedServices) {
            String serviceId = entry.getKey();
            ApiLinkProperties.ServiceConfig service = entry.getValue();
            String authType = (service != null && service.auth() != null) ? service.auth().type() : "unknown";
            List<OpenApiOperationSpec> ops = compiledByService.getOrDefault(serviceId, List.of());
            out.println("service=" + serviceId + " authType=" + authType + " activeTools=" + ops.size());
            for (OpenApiOperationSpec op : ops) {
                out.println("  - " + op.toolName() + " (" + op.actionType() + " "
                        + op.httpMethod() + " " + op.pathTemplate() + ")");
            }
        }
        return 0;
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
