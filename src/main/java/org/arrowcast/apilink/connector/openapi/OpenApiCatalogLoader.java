package org.arrowcast.apilink.connector.openapi;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.arrowcast.apilink.config.ApiLinkProperties;
import org.arrowcast.apilink.spi.ActionType;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.snakeyaml.engine.v2.api.LoadSettings;
import org.springframework.core.io.Resource;
import org.springframework.core.io.ResourceLoader;
import org.springframework.stereotype.Component;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.dataformat.yaml.YAMLFactory;
import tools.jackson.dataformat.yaml.YAMLMapper;

/**
 * Pure Jackson 3 startup compiler for SHA-256-pinned local OpenAPI 3.0 / 3.1 YAML or JSON specs.
 * Compacts schemas strictly for allowlisted active operations, enforces {@code DELETE} bans and
 * opt-in {@code WRITE} rules, builds nested collision-free {@code {path?, query?, headers?, body?}}
 * MCP schemas, and releases raw {@link JsonNode} trees before returning.
 */
@Component
public class OpenApiCatalogLoader {

    public static final int MAX_SPEC_CODE_POINTS = 20 * 1024 * 1024;
    public static final int MAX_YAML_ALIASES = 50;
    public static final int MAX_TOOL_NAME_LENGTH = 64;

    private static final Logger log = LoggerFactory.getLogger(OpenApiCatalogLoader.class);
    private static final HexFormat HEX = HexFormat.of();
    private static final Pattern VALID_TOOL_NAME = Pattern.compile("^[a-zA-Z0-9_-]{1,64}$");
    private static final Pattern VALID_TOOL_SUFFIX = Pattern.compile("^[a-zA-Z0-9_-]+$");
    private static final Pattern PATH_PLACEHOLDER = Pattern.compile("\\{([^}]+)}");
    private static final Set<String> HTTP_METHODS = Set.of(
            "get", "head", "post", "put", "patch", "delete", "options", "trace", "connect"
    );
    private static final String SUPPORTED_BODY_MEDIA_DESC =
            "[application/json, application/*+json, application/x-www-form-urlencoded]";

    private final ApiLinkProperties properties;
    private final ResourceLoader resourceLoader;
    private final YAMLMapper yamlMapper;
    private final JsonMapper jsonMapper;

    public OpenApiCatalogLoader(ApiLinkProperties properties, ResourceLoader resourceLoader) {
        this.properties = Objects.requireNonNull(properties, "properties must not be null");
        this.resourceLoader = Objects.requireNonNull(resourceLoader, "resourceLoader must not be null");
        YAMLFactory factory = YAMLFactory.builder()
                .loadSettings(LoadSettings.builder()
                        .setCodePointLimit(MAX_SPEC_CODE_POINTS)
                        .setMaxAliasesForCollections(MAX_YAML_ALIASES)
                        .build())
                .build();
        this.yamlMapper = YAMLMapper.builder(factory).build();
        this.jsonMapper = JsonMapper.builder().build();
    }

    public Map<String, OpenApiOperationSpec> loadAll() {
        SelectiveSchemaCompactor compactor = new SelectiveSchemaCompactor(
                properties.defaults().maxDescriptionChars());
        Map<String, OpenApiOperationSpec> catalog = new LinkedHashMap<>();

        for (Map.Entry<String, ApiLinkProperties.ServiceConfig> entry : properties.services().entrySet()) {
            String serviceId = entry.getKey();
            ApiLinkProperties.ServiceConfig service = entry.getValue();
            Map<String, OpenApiOperationSpec> serviceOps = compileService(serviceId, service, compactor);

            for (Map.Entry<String, OpenApiOperationSpec> opEntry : serviceOps.entrySet()) {
                if (catalog.putIfAbsent(opEntry.getKey(), opEntry.getValue()) != null) {
                    throw new IllegalStateException("Duplicate compiled MCP tool name: " + opEntry.getKey());
                }
            }
        }
        return Collections.unmodifiableMap(catalog);
    }

    public Map<String, OpenApiOperationSpec> compileService(
            String serviceId,
            ApiLinkProperties.ServiceConfig service
    ) {
        SelectiveSchemaCompactor compactor = new SelectiveSchemaCompactor(
                properties.defaults().maxDescriptionChars());
        return compileService(serviceId, service, compactor);
    }

    private Map<String, OpenApiOperationSpec> compileService(
            String serviceId,
            ApiLinkProperties.ServiceConfig service,
            SelectiveSchemaCompactor compactor
    ) {
        byte[] specBytes = loadAndVerifyPinnedSpecBytes(serviceId, service);
        JsonNode rootDoc = parseOpenApiDocument(serviceId, service.specPath(), specBytes);

        JsonNode pathsNode = rootDoc.get("paths");
        if (pathsNode == null || !pathsNode.isObject() || pathsNode.isEmpty()) {
            throw new IllegalStateException("OpenAPI spec for service '" + serviceId + "' has no 'paths' object");
        }

        ApiLinkProperties.ExposeConfig expose = service.expose();
        if (expose == null || expose.operationIds().isEmpty()) {
            throw new IllegalStateException("Service '" + serviceId + "' has empty expose.operation-ids");
        }

        Set<String> allowlist = new LinkedHashSet<>(expose.operationIds());
        Set<String> readOverrides = new LinkedHashSet<>(expose.readOverrides());
        Set<String> enabledWriteTools = new LinkedHashSet<>(expose.enabledWriteTools());
        Map<String, String> aliasBySelector = buildAliasMap(serviceId, expose.toolNameAliases());

        Set<String> matchedAllowlistSelectors = new LinkedHashSet<>();
        Set<String> matchedReadOverrides = new LinkedHashSet<>();
        Set<String> matchedEnabledWrites = new LinkedHashSet<>();
        Set<String> matchedAliases = new LinkedHashSet<>();
        Map<String, String> seenToolNameToSelector = new LinkedHashMap<>();

        Map<String, OpenApiOperationSpec> activeTools = new LinkedHashMap<>();
        List<String> loggedReadOverrides = new ArrayList<>();
        List<String> loggedEnabledWrites = new ArrayList<>();

        for (Map.Entry<String, JsonNode> pathEntry : pathsNode.properties()) {
            String pathTemplate = pathEntry.getKey();
            JsonNode pathItem = pathEntry.getValue();
            if (pathItem == null || !pathItem.isObject()) {
                continue;
            }
            if (pathItem.has("$ref")) {
                pathItem = compactor.resolveLocalRef(pathItem, rootDoc);
            }

            JsonNode pathLevelParams = pathItem.get("parameters");

            for (Map.Entry<String, JsonNode> methodEntry : pathItem.properties()) {
                String methodLower = methodEntry.getKey().toLowerCase(Locale.ROOT);
                if (!HTTP_METHODS.contains(methodLower)) {
                    continue;
                }
                JsonNode opNode = methodEntry.getValue();
                if (opNode == null || !opNode.isObject()) {
                    continue;
                }

                String httpMethod = methodLower.toUpperCase(Locale.ROOT);
                String operationId = extractString(opNode, "operationId");
                String methodPathSelector = httpMethod + " " + pathTemplate;

                String matchedSelector = matchSelector(allowlist, operationId, methodPathSelector);
                if (matchedSelector == null) {
                    continue;
                }
                matchedAllowlistSelectors.add(matchedSelector);

                String matchedAliasSelector = matchSelector(aliasBySelector.keySet(), operationId, methodPathSelector);
                String explicitAlias = matchedAliasSelector != null ? aliasBySelector.get(matchedAliasSelector) : null;
                String toolName = resolveToolName(serviceId, operationId, methodLower, pathTemplate, explicitAlias);
                if (!VALID_TOOL_NAME.matcher(toolName).matches()) {
                    throw new IllegalStateException(
                            "Compiled tool name '" + toolName + "' exceeds " + MAX_TOOL_NAME_LENGTH
                                    + " chars or contains invalid characters; configure expose.tool-name-aliases");
                }

                // Pre-filter collision detection before skipping un-opted writes / banned deletes
                String selectorLabel = !operationId.isEmpty()
                        ? operationId + " (" + methodPathSelector + ")"
                        : methodPathSelector;
                String priorSelector = seenToolNameToSelector.putIfAbsent(toolName, selectorLabel);
                if (priorSelector != null) {
                    throw new IllegalStateException(
                            "Colliding compiled tool name '" + toolName + "' in service '" + serviceId
                                    + "' between '" + priorSelector + "' and '" + selectorLabel
                                    + "'; configure expose.tool-name-aliases to disambiguate");
                }

                String matchedReadOverride = matchOverrideSelector(readOverrides, operationId, methodPathSelector, toolName);
                boolean inEnabledWrites = enabledWriteTools.contains(toolName);

                ActionType actionType = classifyAction(
                        serviceId, httpMethod, toolName, matchedReadOverride != null, inEnabledWrites);

                if (matchedReadOverride != null) {
                    matchedReadOverrides.add(matchedReadOverride);
                    loggedReadOverrides.add(toolName);
                }
                if (inEnabledWrites) {
                    matchedEnabledWrites.add(toolName);
                    loggedEnabledWrites.add(toolName);
                }

                if (actionType == ActionType.DESTRUCTIVE || actionType == ActionType.UNKNOWN) {
                    if (matchedAliasSelector != null) {
                        throw new IllegalStateException(
                                "Alias selector '" + matchedAliasSelector + "' in service '" + serviceId
                                        + "' targets banned or unsupported operation '" + toolName + "'");
                    }
                    continue;
                }
                if (actionType == ActionType.WRITE && !inEnabledWrites) {
                    if (matchedAliasSelector != null) {
                        throw new IllegalStateException(
                                "Alias selector '" + matchedAliasSelector + "' in service '" + serviceId
                                        + "' targets un-opted WRITE operation '" + toolName
                                        + "'; add '" + toolName + "' to expose.enabled-write-tools or remove the alias");
                    }
                    continue;
                }

                if (matchedAliasSelector != null) {
                    matchedAliases.add(matchedAliasSelector);
                }

                OpenApiOperationSpec spec = compileOperation(
                        serviceId, toolName, httpMethod, pathTemplate, actionType,
                        pathLevelParams, opNode, rootDoc, compactor);

                if (activeTools.putIfAbsent(toolName, spec) != null) {
                    throw new IllegalStateException(
                            "Colliding tool name '" + toolName + "' in service '" + serviceId + "'");
                }
            }
        }

        verifyNoDanglingSelectors(serviceId, "expose.operation-ids", allowlist, matchedAllowlistSelectors);
        verifyNoDanglingSelectors(serviceId, "expose.read-overrides", readOverrides, matchedReadOverrides);
        verifyNoDanglingSelectors(serviceId, "expose.enabled-write-tools", enabledWriteTools, matchedEnabledWrites);
        verifyNoDanglingSelectors(serviceId, "expose.tool-name-aliases", aliasBySelector.keySet(), matchedAliases);
        verifyNoDanglingSelectors(
                serviceId, "expose.response-projections", expose.responseProjections().keySet(), activeTools.keySet());

        if (activeTools.isEmpty()) {
            throw new IllegalStateException(
                    "Service '" + serviceId + "' compiled zero active MCP tools from expose.operation-ids");
        }
        int maxTools = properties.defaults().maxToolsPerService();
        if (activeTools.size() > maxTools) {
            throw new IllegalStateException(
                    "Service '" + serviceId + "' exposes " + activeTools.size()
                            + " active tools, exceeding max-tools-per-service (" + maxTools + ")");
        }

        logStartupSummary(serviceId, activeTools, loggedReadOverrides, loggedEnabledWrites);
        return activeTools;
    }

    private OpenApiOperationSpec compileOperation(
            String serviceId,
            String toolName,
            String httpMethod,
            String pathTemplate,
            ActionType actionType,
            JsonNode pathLevelParams,
            JsonNode opNode,
            JsonNode rootDoc,
            SelectiveSchemaCompactor compactor
    ) {
        String rawDesc = extractString(opNode, "summary");
        if (rawDesc.isEmpty()) {
            rawDesc = extractString(opNode, "description");
        }
        String description = compactor.truncateDescription(rawDesc);

        List<OpenApiParameterSpec> mergedParams = mergeParameters(
                toolName, pathLevelParams, opNode.get("parameters"), rootDoc, compactor);

        validatePathTemplateParameters(serviceId, toolName, pathTemplate, mergedParams);

        RequestBodyCompiled body = compileRequestBody(serviceId, toolName, opNode.get("requestBody"), rootDoc, compactor);

        Map<String, Object> inputSchema = buildNestedInputSchema(mergedParams, body);

        return new OpenApiOperationSpec(
                toolName,
                serviceId,
                description,
                httpMethod,
                pathTemplate,
                actionType,
                mergedParams,
                body == null ? null : body.contentType(),
                body != null && body.required(),
                inputSchema
        );
    }

    private List<OpenApiParameterSpec> mergeParameters(
            String toolName,
            JsonNode pathLevelParams,
            JsonNode opLevelParams,
            JsonNode rootDoc,
            SelectiveSchemaCompactor compactor
    ) {
        Map<String, OpenApiParameterSpec> byKey = new LinkedHashMap<>();
        collectParameters(toolName, pathLevelParams, rootDoc, compactor, byKey);
        collectParameters(toolName, opLevelParams, rootDoc, compactor, byKey);
        return List.copyOf(byKey.values());
    }

    private static void validatePathTemplateParameters(
            String serviceId,
            String toolName,
            String pathTemplate,
            List<OpenApiParameterSpec> mergedParams
    ) {
        Set<String> declaredPathParams = new LinkedHashSet<>();
        for (OpenApiParameterSpec param : mergedParams) {
            if ("path".equals(param.location())) {
                declaredPathParams.add(param.name());
            }
        }
        Matcher matcher = PATH_PLACEHOLDER.matcher(pathTemplate);
        StringBuilder stripped = new StringBuilder();
        while (matcher.find()) {
            String placeholder = matcher.group(1);
            if (!declaredPathParams.contains(placeholder)) {
                throw new IllegalStateException(
                        "Operation '" + toolName + "' in service '" + serviceId
                                + "' declares path template '" + pathTemplate
                                + "' with placeholder '{" + placeholder
                                + "}' that has no matching 'in: path' parameter");
            }
            matcher.appendReplacement(stripped, "");
        }
        matcher.appendTail(stripped);
        if (stripped.indexOf("{") >= 0 || stripped.indexOf("}") >= 0) {
            throw new IllegalStateException(
                    "Operation '" + toolName + "' in service '" + serviceId
                            + "' has malformed braces in path template '" + pathTemplate + "'");
        }
    }

    private void collectParameters(
            String toolName,
            JsonNode paramsNode,
            JsonNode rootDoc,
            SelectiveSchemaCompactor compactor,
            Map<String, OpenApiParameterSpec> target
    ) {
        if (paramsNode == null || !paramsNode.isArray()) {
            return;
        }
        for (JsonNode rawParam : paramsNode) {
            JsonNode param = compactor.resolveLocalRef(rawParam, rootDoc);
            if (param == null || !param.isObject()) {
                continue;
            }
            String name = extractString(param, "name");
            String location = extractString(param, "in").toLowerCase(Locale.ROOT);
            if (name.isEmpty() || location.isEmpty()) {
                continue;
            }
            if (!"path".equals(location) && !"query".equals(location) && !"header".equals(location)) {
                boolean required = param.has("required") && param.get("required").booleanValue();
                if (required) {
                    throw new IllegalStateException(
                            "Unsupported required parameter location '" + location + "' for parameter '" + name + "'");
                }
                continue;
            }
            boolean required = "path".equals(location)
                    || (param.has("required") && param.get("required").booleanValue());
            String style;
            boolean explode;
            if ("query".equals(location)) {
                String rawStyle = extractString(param, "style");
                style = rawStyle.isEmpty() ? "form" : rawStyle;
                if (!"form".equals(style)) {
                    throw new IllegalStateException(
                            "Unsupported query parameter style '" + style + "' for parameter '" + name
                                    + "' in operation '" + toolName + "' (only 'form' is supported)");
                }
                if (param.has("explode") && !param.get("explode").isNull()) {
                    if (!param.get("explode").isBoolean()) {
                        throw new IllegalStateException(
                                "Non-boolean 'explode' attribute for query parameter '" + name
                                        + "' in operation '" + toolName + "'");
                    }
                    explode = param.get("explode").booleanValue();
                } else {
                    explode = true;
                }
            } else {
                String rawStyle = extractString(param, "style");
                style = rawStyle.isEmpty() ? "simple" : rawStyle;
                explode = param.has("explode") && param.get("explode").isBoolean()
                        && param.get("explode").booleanValue();
            }

            Map<String, Object> schema = param.has("schema")
                    ? compactor.compact(param.get("schema"), rootDoc, toolName, location + "." + name)
                    : Map.of("type", "string");

            String dedupKey = location + ":" + ("header".equals(location) ? name.toLowerCase(Locale.ROOT) : name);
            target.put(dedupKey, new OpenApiParameterSpec(name, location, required, schema, style, explode));
        }
    }

    private RequestBodyCompiled compileRequestBody(
            String serviceId,
            String toolName,
            JsonNode rawBodyNode,
            JsonNode rootDoc,
            SelectiveSchemaCompactor compactor
    ) {
        if (rawBodyNode == null || rawBodyNode.isMissingNode() || rawBodyNode.isNull()) {
            return null;
        }
        JsonNode bodyNode = compactor.resolveLocalRef(rawBodyNode, rootDoc);
        if (bodyNode == null || !bodyNode.isObject()) {
            return null;
        }

        boolean required = bodyNode.has("required") && bodyNode.get("required").booleanValue();
        JsonNode contentNode = bodyNode.get("content");
        if (contentNode == null || !contentNode.isObject() || contentNode.isEmpty()) {
            throw new IllegalStateException(
                    "Operation '" + toolName + "' in service '" + serviceId + "' has requestBody without content");
        }

        // Prefer application/json, then any application/*+json, then application/x-www-form-urlencoded
        String selectedMediaType = null;
        JsonNode mediaObject = null;
        for (Map.Entry<String, JsonNode> entry : contentNode.properties()) {
            String normalized = normalizeMediaType(entry.getKey());
            if ("application/json".equals(normalized)) {
                selectedMediaType = "application/json";
                mediaObject = entry.getValue();
                break;
            }
        }
        if (selectedMediaType == null) {
            for (Map.Entry<String, JsonNode> entry : contentNode.properties()) {
                String normalized = normalizeMediaType(entry.getKey());
                if (isStructuredJsonMediaType(normalized)) {
                    selectedMediaType = normalized;
                    mediaObject = entry.getValue();
                    break;
                }
            }
        }
        if (selectedMediaType == null) {
            for (Map.Entry<String, JsonNode> entry : contentNode.properties()) {
                String normalized = normalizeMediaType(entry.getKey());
                if ("application/x-www-form-urlencoded".equals(normalized)) {
                    selectedMediaType = "application/x-www-form-urlencoded";
                    mediaObject = entry.getValue();
                    break;
                }
            }
        }

        if (selectedMediaType == null || mediaObject == null) {
            throw new IllegalStateException(
                    "Operation '" + toolName + "' in service '" + serviceId
                            + "' uses unsupported requestBody media types (only "
                            + SUPPORTED_BODY_MEDIA_DESC + " are supported)");
        }

        Map<String, Object> schema = mediaObject.has("schema")
                ? compactor.compact(mediaObject.get("schema"), rootDoc, toolName, "body")
                : Map.of("type", "object");

        return new RequestBodyCompiled(selectedMediaType, required, schema);
    }

    private Map<String, Object> buildNestedInputSchema(
            List<OpenApiParameterSpec> params,
            RequestBodyCompiled body
    ) {
        Map<String, Object> topProperties = new LinkedHashMap<>();
        List<String> topRequired = new ArrayList<>();

        addParameterSection("path", params, "path", topProperties, topRequired);
        addParameterSection("query", params, "query", topProperties, topRequired);
        addParameterSection("headers", params, "header", topProperties, topRequired);

        if (body != null) {
            topProperties.put("body", body.schema());
            if (body.required()) {
                topRequired.add("body");
            }
        }

        Map<String, Object> root = new LinkedHashMap<>();
        root.put("type", "object");
        root.put("additionalProperties", false);
        root.put("properties", Collections.unmodifiableMap(topProperties));
        if (!topRequired.isEmpty()) {
            root.put("required", List.copyOf(topRequired));
        }
        return Collections.unmodifiableMap(root);
    }

    private void addParameterSection(
            String sectionName,
            List<OpenApiParameterSpec> params,
            String location,
            Map<String, Object> topProperties,
            List<String> topRequired
    ) {
        Map<String, Object> sectionProps = new LinkedHashMap<>();
        List<String> sectionRequired = new ArrayList<>();

        for (OpenApiParameterSpec param : params) {
            if (!location.equals(param.location())) {
                continue;
            }
            sectionProps.put(param.name(), param.schema());
            if (param.required()) {
                sectionRequired.add(param.name());
            }
        }

        if (sectionProps.isEmpty()) {
            return;
        }

        Map<String, Object> section = new LinkedHashMap<>();
        section.put("type", "object");
        section.put("additionalProperties", false);
        section.put("properties", Collections.unmodifiableMap(sectionProps));
        if (!sectionRequired.isEmpty()) {
            section.put("required", List.copyOf(sectionRequired));
            topRequired.add(sectionName);
        }
        topProperties.put(sectionName, Collections.unmodifiableMap(section));
    }

    private byte[] loadAndVerifyPinnedSpecBytes(String serviceId, ApiLinkProperties.ServiceConfig service) {
        String specPath = service.specPath();
        if (specPath == null || specPath.isBlank()) {
            throw new IllegalStateException("Missing spec-path for service '" + serviceId + "'");
        }
        String lower = specPath.trim().toLowerCase(Locale.ROOT);
        if (!lower.startsWith("classpath:") && !lower.startsWith("file:")) {
            throw new IllegalStateException(
                    "Remote or unsupported spec-path forbidden for service '" + serviceId + "': " + specPath);
        }

        Resource resource = resourceLoader.getResource(specPath.trim());
        if (!resource.exists()) {
            throw new IllegalStateException(
                    "Pinned OpenAPI spec does not exist for service '" + serviceId + "': " + specPath);
        }

        byte[] bytes;
        try (InputStream in = resource.getInputStream()) {
            bytes = readBoundedSpecBytes(in, serviceId, specPath);
        } catch (IOException ex) {
            throw new IllegalStateException(
                    "Failed to read OpenAPI spec for service '" + serviceId + "': " + specPath, ex);
        }

        String actualSha256 = sha256Hex(bytes);
        String expectedSha256 = service.specSha256() == null ? "" : service.specSha256().trim().toLowerCase(Locale.ROOT);
        if (!actualSha256.equals(expectedSha256)) {
            throw new IllegalStateException(
                    "SHA-256 mismatch for service '" + serviceId + "' spec '" + specPath
                            + "': expected=" + expectedSha256 + ", actual=" + actualSha256);
        }
        return bytes;
    }

    private static byte[] readBoundedSpecBytes(InputStream in, String serviceId, String specPath) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream(8192);
        byte[] buf = new byte[8192];
        int total = 0;
        int read;
        while ((read = in.read(buf)) != -1) {
            if (read > MAX_SPEC_CODE_POINTS - total) {
                throw new IllegalStateException(
                        "OpenAPI spec for service '" + serviceId + "' ('" + specPath
                                + "') exceeds maximum allowed size of " + MAX_SPEC_CODE_POINTS + " bytes");
            }
            total += read;
            out.write(buf, 0, read);
        }
        return out.toByteArray();
    }

    private JsonNode parseOpenApiDocument(String serviceId, String specPath, byte[] specBytes) {
        JsonNode root;
        try {
            if (isJsonSpec(specPath, specBytes)) {
                root = jsonMapper.readTree(specBytes);
            } else {
                root = yamlMapper.readTree(specBytes);
            }
        } catch (RuntimeException ex) {
            throw new IllegalStateException(
                    "Failed to parse OpenAPI 3.x YAML/JSON for service '" + serviceId + "'", ex);
        }
        if (root == null || !root.isObject()) {
            throw new IllegalStateException(
                    "OpenAPI document for service '" + serviceId + "' must be a YAML/JSON object");
        }
        String version = extractString(root, "openapi");
        if (!version.startsWith("3.0.") && !version.startsWith("3.1.")) {
            throw new IllegalStateException(
                    "Unsupported OpenAPI version for service '" + serviceId
                            + "' (expected 3.0.x or 3.1.x, got '" + version + "')");
        }
        return root;
    }

    static boolean isJsonSpec(String specPath, byte[] specBytes) {
        if (specPath != null && specPath.trim().toLowerCase(Locale.ROOT).endsWith(".json")) {
            return true;
        }
        if (specBytes == null || specBytes.length == 0) {
            return false;
        }
        int i = 0;
        if (specBytes.length >= 3
                && (specBytes[0] & 0xFF) == 0xEF
                && (specBytes[1] & 0xFF) == 0xBB
                && (specBytes[2] & 0xFF) == 0xBF) {
            i = 3;
        }
        while (i < specBytes.length) {
            byte b = specBytes[i];
            if (b == ' ' || b == '\t' || b == '\r' || b == '\n') {
                i++;
                continue;
            }
            return b == '{';
        }
        return false;
    }

    static boolean isStructuredJsonMediaType(String normalizedMediaType) {
        return normalizedMediaType != null
                && normalizedMediaType.startsWith("application/")
                && normalizedMediaType.endsWith("+json")
                && normalizedMediaType.length() > "application/+json".length();
    }

    private static ActionType classifyAction(
            String serviceId,
            String httpMethod,
            String toolName,
            boolean inReadOverrides,
            boolean inEnabledWrites
    ) {
        return switch (httpMethod) {
            case "DELETE" -> {
                if (inReadOverrides || inEnabledWrites) {
                    throw new IllegalStateException(
                            "DELETE operation '" + toolName + "' in service '" + serviceId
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
                    throw new IllegalStateException(
                            "POST operation '" + toolName + "' cannot appear in both read-overrides and enabled-write-tools");
                }
                yield inReadOverrides ? ActionType.READ : ActionType.WRITE;
            }
            case "PUT", "PATCH" -> {
                if (inReadOverrides) {
                    throw new IllegalStateException(
                            httpMethod + " operation '" + toolName + "' cannot be overridden as READ in read-overrides");
                }
                yield ActionType.WRITE;
            }
            default -> {
                if (inReadOverrides || inEnabledWrites) {
                    throw new IllegalStateException(
                            "Unsupported HTTP method '" + httpMethod + "' for '" + toolName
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

    private static String matchOverrideSelector(
            Set<String> selectors,
            String operationId,
            String methodPathSelector,
            String toolName
    ) {
        String matched = matchSelector(selectors, operationId, methodPathSelector);
        if (matched != null) {
            return matched;
        }
        if (selectors.contains(toolName)) {
            return toolName;
        }
        return null;
    }

    private static void verifyNoDanglingSelectors(
            String serviceId,
            String fieldName,
            Set<String> configured,
            Set<String> matched
    ) {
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

    private static Map<String, String> buildAliasMap(
            String serviceId,
            List<ApiLinkProperties.ToolNameAlias> aliases
    ) {
        Map<String, String> map = new LinkedHashMap<>();
        Set<String> seenAliases = new LinkedHashSet<>();
        for (ApiLinkProperties.ToolNameAlias entry : aliases) {
            if (entry == null || entry.selector() == null || entry.selector().isBlank()
                    || entry.alias() == null || entry.alias().isBlank()) {
                throw new IllegalStateException(
                        "Service '" + serviceId + "' has blank selector or alias in expose.tool-name-aliases");
            }
            String selector = entry.selector().trim();
            String alias = entry.alias().trim();
            if (!VALID_TOOL_SUFFIX.matcher(alias).matches() || alias.contains("__")) {
                throw new IllegalStateException(
                        "Invalid tool alias '" + alias + "' for selector '" + selector
                                + "' in service '" + serviceId + "'");
            }
            if (map.putIfAbsent(selector, alias) != null) {
                throw new IllegalStateException(
                        "Duplicate selector '" + selector + "' in expose.tool-name-aliases for service '"
                                + serviceId + "'");
            }
            if (!seenAliases.add(alias)) {
                throw new IllegalStateException(
                        "Duplicate alias '" + alias + "' in expose.tool-name-aliases for service '"
                                + serviceId + "'");
            }
        }
        return map;
    }

    private String resolveToolName(
            String serviceId,
            String operationId,
            String methodLower,
            String pathTemplate,
            String explicitAlias
    ) {
        if (explicitAlias != null && !explicitAlias.isBlank()) {
            return serviceId + "__" + explicitAlias.trim();
        }
        if (operationId != null && !operationId.isBlank()) {
            String raw = operationId.trim();
            String sanitized = sanitizeOperationId(raw);
            if (sanitized.isEmpty()) {
                throw new IllegalStateException(
                        "OperationId '" + raw + "' in service '" + serviceId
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
        return rawOperationId.replaceAll("[^a-zA-Z0-9_-]+", "_")
                .replaceAll("^_+|_+$", "");
    }

    static String buildToolName(String serviceId, String operationId, String methodLower, String pathTemplate) {
        if (operationId != null && !operationId.isBlank()) {
            String sanitized = sanitizeOperationId(operationId.trim());
            if (!sanitized.isEmpty()) {
                return serviceId + "__" + sanitized;
            }
        }
        String sanitizedPath = pathTemplate.replaceAll("[^a-zA-Z0-9_-]", "_")
                .replaceAll("_+", "_")
                .replaceAll("^_+|_+$", "");
        if (sanitizedPath.isEmpty()) {
            sanitizedPath = "root";
        }
        return serviceId + "__" + methodLower + "_" + sanitizedPath;
    }

    private static String normalizeMediaType(String raw) {
        if (raw == null) {
            return "";
        }
        int semicolon = raw.indexOf(';');
        String base = semicolon >= 0 ? raw.substring(0, semicolon) : raw;
        return base.trim().toLowerCase(Locale.ROOT);
    }

    private static String extractString(JsonNode node, String field) {
        if (node == null || !node.has(field) || !node.get(field).isString()) {
            return "";
        }
        return node.get(field).asString().trim();
    }

    static String sha256Hex(byte[] bytes) {
        try {
            return HEX.formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 unavailable", ex);
        }
    }

    private static void logStartupSummary(
            String serviceId,
            Map<String, OpenApiOperationSpec> activeTools,
            List<String> readOverrides,
            List<String> enabledWrites
    ) {
        List<String> toolSummaries = activeTools.values().stream()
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

    private record RequestBodyCompiled(
            String contentType,
            boolean required,
            Map<String, Object> schema
    ) {
    }
}
