package io.github.agrosu.apilink.connector.openapi;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import io.github.agrosu.apilink.spi.ActionType;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

final class OpenApiOperationCompiler {

	private static final Pattern PATH_PLACEHOLDER = Pattern.compile("\\{([^}]+)}");

	private static final String SUPPORTED_BODY_MEDIA_DESC = "[application/json, application/*+json, application/x-www-form-urlencoded]";

	private final JsonMapper jsonMapper;

	OpenApiOperationCompiler(JsonMapper jsonMapper) {
		this.jsonMapper = jsonMapper;
	}

	OpenApiOperationSpec compileOperation(String serviceId, String toolName, String httpMethod, String pathTemplate,
			ActionType actionType, JsonNode pathLevelParams, JsonNode opNode, JsonNode rootDoc,
			SelectiveSchemaCompactor compactor) {
		String rawDesc = OpenApiSpecParser.extractString(opNode, "summary");
		if (rawDesc.isEmpty()) {
			rawDesc = OpenApiSpecParser.extractString(opNode, "description");
		}
		String description = compactor.truncateDescription(rawDesc);

		OpenApiValidationSchema validatorSchema = new OpenApiValidationSchema(rootDoc, jsonMapper);
		Map<String, JsonNode> parameterSchemas = new LinkedHashMap<>();
		List<OpenApiParameterSpec> mergedParams = mergeParameters(toolName, pathLevelParams, opNode.get("parameters"),
				rootDoc, compactor, parameterSchemas);
		validatePathTemplateParameters(serviceId, toolName, pathTemplate, mergedParams);

		RequestBodyCompiled body = compileRequestBody(serviceId, toolName, opNode.get("requestBody"), rootDoc,
				compactor);
		Map<String, Object> inputSchema = buildNestedInputSchema(mergedParams, body, OpenApiParameterSpec::schema,
				body == null ? null : body.schema());
		Map<String, Object> runtimeSchema = buildRuntimeSchema(mergedParams, body, validatorSchema, parameterSchemas);

		return new OpenApiOperationSpec(OpenApiSpecParser.extractString(opNode, "operationId"), toolName, serviceId,
				OpenApiSpecParser.extractString(opNode, "summary"), description, httpMethod, pathTemplate, actionType,
				mergedParams, body == null ? null : body.contentType(), body != null && body.required(), inputSchema,
				runtimeSchema);
	}

	private Map<String, Object> buildRuntimeSchema(List<OpenApiParameterSpec> mergedParams, RequestBodyCompiled body,
			OpenApiValidationSchema validatorSchema, Map<String, JsonNode> parameterSchemas) {
		Object validationBody = body == null || body.sourceSchema() == null ? null
				: validatorSchema.compile(body.sourceSchema());
		Object effectiveBody = validationBody == null && body != null ? body.schema() : validationBody;
		return validatorSchema.attachDefinitions(buildNestedInputSchema(mergedParams, body, parameter -> {
			JsonNode source = parameterSchemas.get(parameterKey(parameter.location(), parameter.name()));
			return source == null ? parameter.schema() : validatorSchema.compile(source);
		}, effectiveBody));
	}

	private List<OpenApiParameterSpec> mergeParameters(String toolName, JsonNode pathLevelParams,
			JsonNode opLevelParams, JsonNode rootDoc, SelectiveSchemaCompactor compactor,
			Map<String, JsonNode> parameterSchemas) {
		Map<String, OpenApiParameterSpec> byKey = new LinkedHashMap<>();
		collectParameters(toolName, pathLevelParams, rootDoc, compactor, byKey, parameterSchemas);
		collectParameters(toolName, opLevelParams, rootDoc, compactor, byKey, parameterSchemas);
		return List.copyOf(byKey.values());
	}

	private static void validatePathTemplateParameters(String serviceId, String toolName, String pathTemplate,
			List<OpenApiParameterSpec> mergedParams) {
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
				throw new IllegalStateException("Operation '" + toolName + "' in service '" + serviceId
						+ "' declares path template '" + pathTemplate + "' with placeholder '{" + placeholder
						+ "}' that has no matching 'in: path' parameter");
			}
			matcher.appendReplacement(stripped, "");
		}
		matcher.appendTail(stripped);
		if (stripped.indexOf("{") >= 0 || stripped.indexOf("}") >= 0) {
			throw new IllegalStateException("Operation '" + toolName + "' in service '" + serviceId
					+ "' has malformed braces in path template '" + pathTemplate + "'");
		}
	}

	private void collectParameters(String toolName, JsonNode paramsNode, JsonNode rootDoc,
			SelectiveSchemaCompactor compactor, Map<String, OpenApiParameterSpec> target,
			Map<String, JsonNode> parameterSchemas) {
		if (paramsNode == null || !paramsNode.isArray()) {
			return;
		}
		for (JsonNode rawParam : paramsNode) {
			JsonNode param = compactor.resolveLocalRef(rawParam, rootDoc);
			if (param == null || !param.isObject()) {
				continue;
			}
			compileSingleParameter(toolName, param, rootDoc, compactor, target, parameterSchemas);
		}
	}

	private void compileSingleParameter(String toolName, JsonNode param, JsonNode rootDoc,
			SelectiveSchemaCompactor compactor, Map<String, OpenApiParameterSpec> target,
			Map<String, JsonNode> parameterSchemas) {
		String name = OpenApiSpecParser.extractString(param, "name");
		String location = OpenApiSpecParser.extractString(param, "in").toLowerCase(Locale.ROOT);
		if (name.isEmpty() || location.isEmpty()) {
			return;
		}
		if (!isSupportedLocation(location)) {
			if (param.has("required") && param.get("required").booleanValue()) {
				throw new IllegalStateException(
						"Unsupported required parameter location '" + location + "' for parameter '" + name + "'");
			}
			return;
		}

		boolean required = "path".equals(location) || (param.has("required") && param.get("required").booleanValue());
		ParameterSerialization serialization = resolveParameterSerialization(toolName, name, location, param);
		Map<String, Object> schema = param.has("schema")
				? compactor.compact(param.get("schema"), rootDoc, toolName, location + "." + name)
				: Map.of("type", "string");

		String dedupKey = parameterKey(location, name);
		target.put(dedupKey, new OpenApiParameterSpec(name, location, required, schema, serialization.style(),
				serialization.explode()));
		parameterSchemas.put(dedupKey, param.get("schema"));
	}

	private static boolean isSupportedLocation(String location) {
		return "path".equals(location) || "query".equals(location) || "header".equals(location);
	}

	private static ParameterSerialization resolveParameterSerialization(String toolName, String name, String location,
			JsonNode param) {
		String rawStyle = OpenApiSpecParser.extractString(param, "style");
		if ("query".equals(location)) {
			String style = rawStyle.isEmpty() ? "form" : rawStyle;
			if (!"form".equals(style)) {
				throw new IllegalStateException("Unsupported query parameter style '" + style + "' for parameter '"
						+ name + "' in operation '" + toolName + "' (only 'form' is supported)");
			}
			boolean explode = resolveQueryExplode(toolName, name, param);
			return new ParameterSerialization(style, explode);
		}
		String style = rawStyle.isEmpty() ? "simple" : rawStyle;
		boolean explode = param.has("explode") && param.get("explode").isBoolean()
				&& param.get("explode").booleanValue();
		return new ParameterSerialization(style, explode);
	}

	private static boolean resolveQueryExplode(String toolName, String name, JsonNode param) {
		if (!param.has("explode") || param.get("explode").isNull()) {
			return true;
		}
		if (!param.get("explode").isBoolean()) {
			throw new IllegalStateException("Non-boolean 'explode' attribute for query parameter '" + name
					+ "' in operation '" + toolName + "'");
		}
		return param.get("explode").booleanValue();
	}

	private static String parameterKey(String location, String name) {
		return location + ":" + ("header".equals(location) ? name.toLowerCase(Locale.ROOT) : name);
	}

	private RequestBodyCompiled compileRequestBody(String serviceId, String toolName, JsonNode rawBodyNode,
			JsonNode rootDoc, SelectiveSchemaCompactor compactor) {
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

		Map.Entry<String, JsonNode> selected = selectRequestBodyMedia(contentNode);
		if (selected == null) {
			throw new IllegalStateException("Operation '" + toolName + "' in service '" + serviceId
					+ "' uses unsupported requestBody media types (only " + SUPPORTED_BODY_MEDIA_DESC
					+ " are supported)");
		}

		Map<String, Object> schema = selected.getValue().has("schema")
				? compactor.compact(selected.getValue().get("schema"), rootDoc, toolName, "body")
				: Map.of("type", "object");

		return new RequestBodyCompiled(selected.getKey(), required, schema, selected.getValue().get("schema"));
	}

	private static Map.Entry<String, JsonNode> selectRequestBodyMedia(JsonNode contentNode) {
		Map.Entry<String, JsonNode> structuredJson = null;
		Map.Entry<String, JsonNode> formEncoded = null;
		for (Map.Entry<String, JsonNode> entry : contentNode.properties()) {
			String normalized = normalizeMediaType(entry.getKey());
			if ("application/json".equals(normalized)) {
				return Map.entry("application/json", entry.getValue());
			}
			if (structuredJson == null && isStructuredJsonMediaType(normalized)) {
				structuredJson = Map.entry(normalized, entry.getValue());
			}
			else if (formEncoded == null && "application/x-www-form-urlencoded".equals(normalized)) {
				formEncoded = Map.entry("application/x-www-form-urlencoded", entry.getValue());
			}
		}
		return structuredJson != null ? structuredJson : formEncoded;
	}

	private Map<String, Object> buildNestedInputSchema(List<OpenApiParameterSpec> params, RequestBodyCompiled body,
			Function<OpenApiParameterSpec, Object> parameterSchema, Object bodySchema) {
		Map<String, Object> topProperties = new LinkedHashMap<>();
		List<String> topRequired = new ArrayList<>();

		addParameterSection("path", params, "path", topProperties, topRequired, parameterSchema);
		addParameterSection("query", params, "query", topProperties, topRequired, parameterSchema);
		addParameterSection("headers", params, "header", topProperties, topRequired, parameterSchema);

		if (body != null) {
			topProperties.put("body", bodySchema);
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

	private void addParameterSection(String sectionName, List<OpenApiParameterSpec> params, String location,
			Map<String, Object> topProperties, List<String> topRequired,
			Function<OpenApiParameterSpec, Object> parameterSchema) {
		Map<String, Object> sectionProps = new LinkedHashMap<>();
		List<String> sectionRequired = new ArrayList<>();

		for (OpenApiParameterSpec param : params) {
			if (!location.equals(param.location())) {
				continue;
			}
			sectionProps.put(param.name(), parameterSchema.apply(param));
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

	static boolean isStructuredJsonMediaType(String normalizedMediaType) {
		return normalizedMediaType != null && normalizedMediaType.startsWith("application/")
				&& normalizedMediaType.endsWith("+json") && normalizedMediaType.length() > "application/+json".length();
	}

	private static String normalizeMediaType(String raw) {
		if (raw == null) {
			return "";
		}
		int semicolon = raw.indexOf(';');
		String base = semicolon >= 0 ? raw.substring(0, semicolon) : raw;
		return base.trim().toLowerCase(Locale.ROOT);
	}

	private record ParameterSerialization(String style, boolean explode) {
	}

	private record RequestBodyCompiled(String contentType, boolean required, Map<String, Object> schema,
			JsonNode sourceSchema) {
	}

}
