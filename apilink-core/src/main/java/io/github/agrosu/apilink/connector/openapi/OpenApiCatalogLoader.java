package io.github.agrosu.apilink.connector.openapi;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Pattern;

import io.github.agrosu.apilink.config.ApiLinkProperties;
import io.github.agrosu.apilink.spi.ActionType;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.io.ResourceLoader;
import org.springframework.stereotype.Component;
import tools.jackson.databind.JsonNode;

@Component
public class OpenApiCatalogLoader {

	public static final int MAX_SPEC_CODE_POINTS = 20 * 1024 * 1024;

	public static final int MAX_YAML_ALIASES = 50;

	public static final int MAX_TOOL_NAME_LENGTH = 64;

	private static final Logger log = LoggerFactory.getLogger(OpenApiCatalogLoader.class);

	private static final Pattern VALID_TOOL_NAME = Pattern.compile("^[a-zA-Z0-9_-]{1,64}$");

	private static final Pattern VALID_TOOL_SUFFIX = Pattern.compile("^[a-zA-Z0-9_-]+$");

	private static final Pattern INVALID_OP_ID_CHARS = Pattern.compile("[^a-zA-Z0-9_-]+");

	private static final Pattern INVALID_PATH_CHARS = Pattern.compile("[^a-zA-Z0-9_-]");

	private static final Pattern MULTIPLE_UNDERSCORES = Pattern.compile("_+");

	private static final Pattern EDGE_UNDERSCORES = Pattern.compile("^_+|_+$");

	private static final Set<String> HTTP_METHODS = Set.of("get", "head", "post", "put", "patch", "delete", "options",
			"trace", "connect");

	private final ApiLinkProperties properties;

	private final OpenApiSpecParser specParser;

	private final OpenApiOperationCompiler operationCompiler;

	public OpenApiCatalogLoader(ApiLinkProperties properties, ResourceLoader resourceLoader) {
		this.properties = Objects.requireNonNull(properties, "properties must not be null");
		Objects.requireNonNull(resourceLoader, "resourceLoader must not be null");
		this.specParser = new OpenApiSpecParser(resourceLoader);
		this.operationCompiler = new OpenApiOperationCompiler(this.specParser.jsonMapper());
	}

	public Map<String, OpenApiOperationSpec> loadAll() {
		SelectiveSchemaCompactor compactor = new SelectiveSchemaCompactor(properties.defaults().maxDescriptionChars());
		Map<String, OpenApiOperationSpec> catalog = new LinkedHashMap<>();

		for (Map.Entry<String, ApiLinkProperties.ServiceConfig> entry : properties.services().entrySet()) {
			Map<String, OpenApiOperationSpec> serviceOps = compileService(entry.getKey(), entry.getValue(), compactor);
			for (Map.Entry<String, OpenApiOperationSpec> opEntry : serviceOps.entrySet()) {
				String toolName = opEntry.getKey();
				if (catalog.containsKey(toolName)) {
					throw new IllegalStateException("Duplicate compiled MCP tool name: " + toolName);
				}
				catalog.put(toolName, opEntry.getValue());
			}
		}
		return Collections.unmodifiableMap(catalog);
	}

	public Map<String, OpenApiOperationSpec> compileService(String serviceId, ApiLinkProperties.ServiceConfig service) {
		SelectiveSchemaCompactor compactor = new SelectiveSchemaCompactor(properties.defaults().maxDescriptionChars());
		return compileService(serviceId, service, compactor);
	}

	public CompiledService compileVerified(String serviceId, ServiceConfig config, byte[] boundedSpecBytes) {
		Objects.requireNonNull(serviceId, "serviceId must not be null");
		Objects.requireNonNull(config, "config must not be null");
		Objects.requireNonNull(boundedSpecBytes, "boundedSpecBytes must not be null");
		if (boundedSpecBytes.length > config.maxSpecBytes()) {
			throw new IllegalArgumentException("OpenAPI spec exceeds maxSpecBytes");
		}
		String digest = sha256Hex(boundedSpecBytes);
		if (!config.expectedSha256Hex().equalsIgnoreCase(digest)) {
			throw new IllegalStateException("OpenAPI SHA-256 mismatch for service '" + serviceId + "'");
		}

		JsonNode rootDoc = specParser.parseOpenApiDocument(serviceId, "in-memory", boundedSpecBytes);
		JsonNode pathsNode = requirePathsObject(serviceId, rootDoc);
		Set<String> allowlist = collectVerifiedOperationIds(serviceId, pathsNode);

		SelectiveSchemaCompactor compactor = new SelectiveSchemaCompactor(properties.defaults().maxDescriptionChars());
		ServiceCompilationContext ctx = new ServiceCompilationContext(serviceId, rootDoc, compactor, allowlist,
				Set.of(), Set.of(), Map.of());
		for (Map.Entry<String, JsonNode> pathEntry : pathsNode.properties()) {
			compilePathItem(ctx, pathEntry.getKey(), pathEntry.getValue(), false);
		}
		return indexCompiledService(ctx.activeTools);
	}

	private Set<String> collectVerifiedOperationIds(String serviceId, JsonNode pathsNode) {
		Set<String> allowlist = new LinkedHashSet<>();
		for (Map.Entry<String, JsonNode> pathEntry : pathsNode.properties()) {
			JsonNode pathItem = pathEntry.getValue();
			if (pathItem == null || !pathItem.isObject()) {
				continue;
			}
			for (Map.Entry<String, JsonNode> methodEntry : pathItem.properties()) {
				String method = methodEntry.getKey().toLowerCase(Locale.ROOT);
				JsonNode operation = methodEntry.getValue();
				if (!HTTP_METHODS.contains(method) || operation == null || !operation.isObject()) {
					continue;
				}
				String operationId = OpenApiSpecParser.extractString(operation, "operationId");
				if (operationId.isBlank()) {
					throw new IllegalStateException("Missing operationId in service '" + serviceId + "' operation "
							+ method.toUpperCase(Locale.ROOT) + " " + pathEntry.getKey());
				}
				if (!allowlist.add(operationId)) {
					throw new IllegalStateException(
							"Duplicate operationId '" + operationId + "' in service '" + serviceId + "'");
				}
			}
		}
		return allowlist;
	}

	private static CompiledService indexCompiledService(Map<String, OpenApiOperationSpec> activeTools) {
		Map<String, OpenApiOperationSpec> byOperationId = new LinkedHashMap<>();
		Map<String, OpenApiOperationSpec> byToolName = new LinkedHashMap<>();
		for (OpenApiOperationSpec operation : activeTools.values()) {
			byOperationId.put(operation.operationId(), operation);
			byToolName.put(operation.toolName(), operation);
		}
		return new CompiledService(Collections.unmodifiableMap(byOperationId), Collections.unmodifiableMap(byToolName));
	}

	private Map<String, OpenApiOperationSpec> compileService(String serviceId, ApiLinkProperties.ServiceConfig service,
			SelectiveSchemaCompactor compactor) {
		byte[] specBytes = specParser.loadAndVerifyPinnedSpecBytes(serviceId, service);
		JsonNode rootDoc = specParser.parseOpenApiDocument(serviceId, service.specPath(), specBytes);
		JsonNode pathsNode = requirePathsObject(serviceId, rootDoc);

		ApiLinkProperties.ExposeConfig expose = service.expose();
		if (expose == null || expose.operationIds().isEmpty()) {
			throw new IllegalStateException("Service '" + serviceId + "' has empty expose.operation-ids");
		}

		ServiceCompilationContext ctx = new ServiceCompilationContext(serviceId, rootDoc, compactor,
				new LinkedHashSet<>(expose.operationIds()), new LinkedHashSet<>(expose.readOverrides()),
				new LinkedHashSet<>(expose.enabledWriteTools()), buildAliasMap(serviceId, expose.toolNameAliases()));

		for (Map.Entry<String, JsonNode> pathEntry : pathsNode.properties()) {
			compilePathItem(ctx, pathEntry.getKey(), pathEntry.getValue(), true);
		}

		verifyCompilationResults(ctx, expose);
		logStartupSummary(serviceId, ctx.activeTools, ctx.loggedReadOverrides, ctx.loggedEnabledWrites);
		return ctx.activeTools;
	}

	private void verifyCompilationResults(ServiceCompilationContext ctx, ApiLinkProperties.ExposeConfig expose) {
		verifyNoDanglingSelectors(ctx.serviceId, "expose.operation-ids", ctx.allowlist, ctx.matchedAllowlistSelectors);
		verifyNoDanglingSelectors(ctx.serviceId, "expose.read-overrides", ctx.readOverrides, ctx.matchedReadOverrides);
		verifyNoDanglingSelectors(ctx.serviceId, "expose.enabled-write-tools", ctx.enabledWriteTools,
				ctx.matchedEnabledWrites);
		verifyNoDanglingSelectors(ctx.serviceId, "expose.tool-name-aliases", ctx.aliasBySelector.keySet(),
				ctx.matchedAliases);
		verifyNoDanglingSelectors(ctx.serviceId, "expose.response-projections", expose.responseProjections().keySet(),
				ctx.activeTools.keySet());

		if (ctx.activeTools.isEmpty()) {
			throw new IllegalStateException(
					"Service '" + ctx.serviceId + "' compiled zero active MCP tools from expose.operation-ids");
		}
		int maxTools = properties.defaults().maxToolsPerService();
		if (ctx.activeTools.size() > maxTools) {
			throw new IllegalStateException("Service '" + ctx.serviceId + "' exposes " + ctx.activeTools.size()
					+ " active tools, exceeding max-tools-per-service (" + maxTools + ")");
		}
	}

	private void compilePathItem(ServiceCompilationContext ctx, String pathTemplate, JsonNode pathItem,
			boolean resolvePathRefs) {
		if (pathItem == null || !pathItem.isObject()) {
			return;
		}
		if (resolvePathRefs && pathItem.has("$ref")) {
			pathItem = ctx.compactor.resolveLocalRef(pathItem, ctx.rootDoc);
		}
		JsonNode pathLevelParams = pathItem.get("parameters");
		for (Map.Entry<String, JsonNode> methodEntry : pathItem.properties()) {
			compileOperationEntry(ctx, pathTemplate, methodEntry.getKey(), methodEntry.getValue(), pathLevelParams);
		}
	}

	private void compileOperationEntry(ServiceCompilationContext ctx, String pathTemplate, String rawMethod,
			JsonNode opNode, JsonNode pathLevelParams) {
		String methodLower = rawMethod.toLowerCase(Locale.ROOT);
		if (!HTTP_METHODS.contains(methodLower) || opNode == null || !opNode.isObject()) {
			return;
		}

		String httpMethod = methodLower.toUpperCase(Locale.ROOT);
		String operationId = OpenApiSpecParser.extractString(opNode, "operationId");
		String methodPathSelector = httpMethod + " " + pathTemplate;
		String matchedSelector = matchSelector(ctx.allowlist, operationId, methodPathSelector);
		if (matchedSelector == null) {
			return;
		}
		ctx.matchedAllowlistSelectors.add(matchedSelector);

		String matchedAliasSelector = matchSelector(ctx.aliasBySelector.keySet(), operationId, methodPathSelector);
		String explicitAlias = matchedAliasSelector != null ? ctx.aliasBySelector.get(matchedAliasSelector) : null;
		String toolName = resolveAndRegisterToolName(ctx, operationId, methodLower, pathTemplate, methodPathSelector,
				explicitAlias);

		ActionType actionType = classifyAndRecordOverrides(ctx, httpMethod, operationId, methodPathSelector, toolName);
		if (!isToolExposed(ctx, actionType, toolName, matchedAliasSelector)) {
			return;
		}
		if (matchedAliasSelector != null) {
			ctx.matchedAliases.add(matchedAliasSelector);
		}

		OpenApiOperationSpec spec = operationCompiler.compileOperation(ctx.serviceId, toolName, httpMethod,
				pathTemplate, actionType, pathLevelParams, opNode, ctx.rootDoc, ctx.compactor);
		if (ctx.activeTools.containsKey(toolName)) {
			throw new IllegalStateException(
					"Colliding tool name '" + toolName + "' in service '" + ctx.serviceId + "'");
		}
		ctx.activeTools.put(toolName, spec);
	}

	private String resolveAndRegisterToolName(ServiceCompilationContext ctx, String operationId, String methodLower,
			String pathTemplate, String methodPathSelector, String explicitAlias) {
		String toolName = resolveToolName(ctx.serviceId, operationId, methodLower, pathTemplate, explicitAlias);
		if (!VALID_TOOL_NAME.matcher(toolName).matches()) {
			throw new IllegalStateException("Compiled tool name '" + toolName + "' exceeds " + MAX_TOOL_NAME_LENGTH
					+ " chars or contains invalid characters; configure expose.tool-name-aliases");
		}
		String selectorLabel = !operationId.isEmpty() ? operationId + " (" + methodPathSelector + ")"
				: methodPathSelector;
		if (ctx.seenToolNameToSelector.containsKey(toolName)) {
			String priorSelector = ctx.seenToolNameToSelector.get(toolName);
			throw new IllegalStateException("Colliding compiled tool name '" + toolName + "' in service '"
					+ ctx.serviceId + "' between '" + priorSelector + "' and '" + selectorLabel
					+ "'; configure expose.tool-name-aliases to disambiguate");
		}
		ctx.seenToolNameToSelector.put(toolName, selectorLabel);
		return toolName;
	}

	private ActionType classifyAndRecordOverrides(ServiceCompilationContext ctx, String httpMethod, String operationId,
			String methodPathSelector, String toolName) {
		String matchedReadOverride = matchOverrideSelector(ctx.readOverrides, operationId, methodPathSelector,
				toolName);
		boolean inEnabledWrites = ctx.enabledWriteTools.contains(toolName);
		ActionType actionType = classifyAction(ctx.serviceId, httpMethod, toolName, matchedReadOverride != null,
				inEnabledWrites);
		if (matchedReadOverride != null) {
			ctx.matchedReadOverrides.add(matchedReadOverride);
			ctx.loggedReadOverrides.add(toolName);
		}
		if (inEnabledWrites) {
			ctx.matchedEnabledWrites.add(toolName);
			ctx.loggedEnabledWrites.add(toolName);
		}
		return actionType;
	}

	private static boolean isToolExposed(ServiceCompilationContext ctx, ActionType actionType, String toolName,
			String matchedAliasSelector) {
		if (actionType == ActionType.DESTRUCTIVE || actionType == ActionType.UNKNOWN) {
			if (matchedAliasSelector != null) {
				throw new IllegalStateException("Alias selector '" + matchedAliasSelector + "' in service '"
						+ ctx.serviceId + "' targets banned or unsupported operation '" + toolName + "'");
			}
			return false;
		}
		if (actionType == ActionType.WRITE && !ctx.enabledWriteTools.contains(toolName)) {
			if (matchedAliasSelector != null) {
				throw new IllegalStateException("Alias selector '" + matchedAliasSelector + "' in service '"
						+ ctx.serviceId + "' targets un-opted WRITE operation '" + toolName + "'; add '" + toolName
						+ "' to expose.enabled-write-tools or remove the alias");
			}
			return false;
		}
		return true;
	}

	private static JsonNode requirePathsObject(String serviceId, JsonNode rootDoc) {
		JsonNode pathsNode = rootDoc.get("paths");
		if (pathsNode == null || !pathsNode.isObject() || pathsNode.isEmpty()) {
			throw new IllegalStateException("OpenAPI spec for service '" + serviceId + "' has no 'paths' object");
		}
		return pathsNode;
	}

	static boolean isJsonSpec(String specPath, byte[] specBytes) {
		return OpenApiSpecParser.isJsonSpec(specPath, specBytes);
	}

	static boolean isStructuredJsonMediaType(String normalizedMediaType) {
		return OpenApiOperationCompiler.isStructuredJsonMediaType(normalizedMediaType);
	}

	private static ActionType classifyAction(String serviceId, String httpMethod, String toolName,
			boolean inReadOverrides, boolean inEnabledWrites) {
		return switch (httpMethod) {
			case "DELETE" -> {
				if (inReadOverrides || inEnabledWrites) {
					throw new IllegalStateException("DELETE operation '" + toolName + "' in service '" + serviceId
							+ "' is hard-banned and cannot be listed in enabled-write-tools or read-overrides");
				}
				yield ActionType.DESTRUCTIVE;
			}
			case "GET", "HEAD" -> {
				if (inEnabledWrites) {
					throw new IllegalStateException(
							"READ operation '" + toolName + "' cannot be listed in enabled-write-tools");
				}
				yield ActionType.READ;
			}
			case "POST" -> {
				if (inReadOverrides && inEnabledWrites) {
					throw new IllegalStateException("POST operation '" + toolName
							+ "' cannot appear in both read-overrides and enabled-write-tools");
				}
				yield inReadOverrides ? ActionType.READ : ActionType.WRITE;
			}
			case "PUT", "PATCH" -> {
				if (inReadOverrides) {
					throw new IllegalStateException(httpMethod + " operation '" + toolName
							+ "' cannot be overridden as READ in read-overrides");
				}
				yield ActionType.WRITE;
			}
			default -> {
				if (inReadOverrides || inEnabledWrites) {
					throw new IllegalStateException("Unsupported HTTP method '" + httpMethod + "' for '" + toolName
							+ "' cannot be enabled in read-overrides or enabled-write-tools");
				}
				yield ActionType.UNKNOWN;
			}
		};
	}

	private static String matchSelector(Set<String> selectors, String operationId, String methodPathSelector) {
		if (!operationId.isEmpty() && selectors.contains(operationId)) {
			return operationId;
		}
		if (selectors.contains(methodPathSelector)) {
			return methodPathSelector;
		}
		return null;
	}

	private static String matchOverrideSelector(Set<String> selectors, String operationId, String methodPathSelector,
			String toolName) {
		String matched = matchSelector(selectors, operationId, methodPathSelector);
		if (matched != null) {
			return matched;
		}
		return selectors.contains(toolName) ? toolName : null;
	}

	private static void verifyNoDanglingSelectors(String serviceId, String fieldName, Set<String> configured,
			Set<String> matched) {
		List<String> unmatched = new ArrayList<>();
		for (String item : configured) {
			if (!matched.contains(item)) {
				unmatched.add(item);
			}
		}
		if (!unmatched.isEmpty()) {
			throw new IllegalStateException(
					"Service '" + serviceId + "' has unmatched/dangling entries in " + fieldName + ": " + unmatched);
		}
	}

	private static Map<String, String> buildAliasMap(String serviceId, List<ApiLinkProperties.ToolNameAlias> aliases) {
		Map<String, String> map = new LinkedHashMap<>();
		Set<String> seenAliases = new LinkedHashSet<>();
		for (ApiLinkProperties.ToolNameAlias entry : aliases) {
			if (entry == null || isBlank(entry.selector()) || isBlank(entry.alias())) {
				throw new IllegalStateException(
						"Service '" + serviceId + "' has blank selector or alias in expose.tool-name-aliases");
			}
			String selector = entry.selector().trim();
			String alias = entry.alias().trim();
			if (!VALID_TOOL_SUFFIX.matcher(alias).matches() || alias.contains("__")) {
				throw new IllegalStateException("Invalid tool alias '" + alias + "' for selector '" + selector
						+ "' in service '" + serviceId + "'");
			}
			if (map.containsKey(selector)) {
				throw new IllegalStateException("Duplicate selector '" + selector
						+ "' in expose.tool-name-aliases for service '" + serviceId + "'");
			}
			map.put(selector, alias);
			if (!seenAliases.add(alias)) {
				throw new IllegalStateException(
						"Duplicate alias '" + alias + "' in expose.tool-name-aliases for service '" + serviceId + "'");
			}
		}
		return map;
	}

	private String resolveToolName(String serviceId, String operationId, String methodLower, String pathTemplate,
			String explicitAlias) {
		if (!isBlank(explicitAlias)) {
			return serviceId + "__" + explicitAlias.trim();
		}
		if (!isBlank(operationId)) {
			String raw = operationId.trim();
			String sanitized = sanitizeOperationId(raw);
			if (sanitized.isEmpty()) {
				throw new IllegalStateException("OperationId '" + raw + "' in service '" + serviceId
						+ "' sanitizes to an empty tool name; configure expose.tool-name-aliases");
			}
			String toolName = serviceId + "__" + sanitized;
			if (!sanitized.equals(raw)) {
				log.atInfo()
					.addKeyValue("service_id", serviceId)
					.addKeyValue("raw_operation_id", raw)
					.addKeyValue("sanitized_tool_name", toolName)
					.log("Sanitized OpenAPI operationId for MCP tool name");
			}
			return toolName;
		}
		return buildToolName(serviceId, operationId, methodLower, pathTemplate);
	}

	static String sanitizeOperationId(String rawOperationId) {
		String replaced = INVALID_OP_ID_CHARS.matcher(rawOperationId).replaceAll("_");
		return EDGE_UNDERSCORES.matcher(replaced).replaceAll("");
	}

	static String buildToolName(String serviceId, String operationId, String methodLower, String pathTemplate) {
		if (!isBlank(operationId)) {
			String sanitized = sanitizeOperationId(operationId.trim());
			if (!sanitized.isEmpty()) {
				return serviceId + "__" + sanitized;
			}
		}
		String replaced = INVALID_PATH_CHARS.matcher(pathTemplate).replaceAll("_");
		String collapsed = MULTIPLE_UNDERSCORES.matcher(replaced).replaceAll("_");
		String sanitizedPath = EDGE_UNDERSCORES.matcher(collapsed).replaceAll("");
		if (sanitizedPath.isEmpty()) {
			sanitizedPath = "root";
		}
		return serviceId + "__" + methodLower + "_" + sanitizedPath;
	}

	static String sha256Hex(byte[] bytes) {
		return OpenApiSpecParser.sha256Hex(bytes);
	}

	private static boolean isBlank(String value) {
		return value == null || value.isBlank();
	}

	private static void logStartupSummary(String serviceId, Map<String, OpenApiOperationSpec> activeTools,
			List<String> readOverrides, List<String> enabledWrites) {
		List<String> toolSummaries = activeTools.values()
			.stream()
			.map(op -> op.toolName() + "(" + op.actionType() + " " + op.httpMethod() + " " + op.pathTemplate() + ")")
			.toList();
		log.atInfo()
			.addKeyValue("service_id", serviceId)
			.addKeyValue("active_tool_count", activeTools.size())
			.addKeyValue("tools", toolSummaries)
			.log("Compiled pinned OpenAPI 3.x service catalog");
		if (!readOverrides.isEmpty()) {
			log.atWarn()
				.addKeyValue("service_id", serviceId)
				.addKeyValue("read_overrides", readOverrides)
				.log("POST operations explicitly overridden to READ");
		}
		if (!enabledWrites.isEmpty()) {
			log.atWarn()
				.addKeyValue("service_id", serviceId)
				.addKeyValue("enabled_write_tools", enabledWrites)
				.log("WRITE tools explicitly enabled for MCP execution");
		}
	}

	private static final class ServiceCompilationContext {

		final String serviceId;

		final JsonNode rootDoc;

		final SelectiveSchemaCompactor compactor;

		final Set<String> allowlist;

		final Set<String> readOverrides;

		final Set<String> enabledWriteTools;

		final Map<String, String> aliasBySelector;

		final Set<String> matchedAllowlistSelectors = new LinkedHashSet<>();

		final Set<String> matchedReadOverrides = new LinkedHashSet<>();

		final Set<String> matchedEnabledWrites = new LinkedHashSet<>();

		final Set<String> matchedAliases = new LinkedHashSet<>();

		final Map<String, String> seenToolNameToSelector = new LinkedHashMap<>();

		final Map<String, OpenApiOperationSpec> activeTools = new LinkedHashMap<>();

		final List<String> loggedReadOverrides = new ArrayList<>();

		final List<String> loggedEnabledWrites = new ArrayList<>();

		ServiceCompilationContext(String serviceId, JsonNode rootDoc, SelectiveSchemaCompactor compactor,
				Set<String> allowlist, Set<String> readOverrides, Set<String> enabledWriteTools,
				Map<String, String> aliasBySelector) {
			this.serviceId = serviceId;
			this.rootDoc = rootDoc;
			this.compactor = compactor;
			this.allowlist = allowlist;
			this.readOverrides = readOverrides;
			this.enabledWriteTools = enabledWriteTools;
			this.aliasBySelector = aliasBySelector;
		}

	}

}
