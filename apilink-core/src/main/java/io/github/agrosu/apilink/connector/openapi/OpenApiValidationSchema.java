package io.github.agrosu.apilink.connector.openapi;

import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.springframework.web.util.UriUtils;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

/**
 * Keeps runtime constraints and embeds only schema definitions reachable from the
 * operation.
 */
final class OpenApiValidationSchema {

	private static final Set<String> UNSUPPORTED_KEYWORDS = Set.of("$id", "$schema", "$anchor", "$dynamicAnchor",
			"$dynamicRef", "$recursiveAnchor", "$recursiveRef", "$vocabulary", "dependencies", "additionalItems");

	private final JsonNode document;

	private final ObjectMapper mapper;

	private final boolean openApi30;

	private final Map<String, String> names = new LinkedHashMap<>();

	private final Map<String, Set<String>> sameInstanceReferences = new LinkedHashMap<>();

	private final Map<String, Object> definitions = new LinkedHashMap<>();

	private int nodes;

	OpenApiValidationSchema(JsonNode document, ObjectMapper mapper) {
		this.document = document;
		this.mapper = mapper;
		this.openApi30 = document.path("openapi").asString().startsWith("3.0.");
	}

	Object compile(JsonNode schema) {
		return compile(schema, 0, null);
	}

	Map<String, Object> attachDefinitions(Map<String, Object> schema) {
		if (definitions.isEmpty()) {
			return schema;
		}
		checkReferenceCycles();
		Map<String, Object> result = new LinkedHashMap<>(schema);
		result.put("$defs", Map.copyOf(definitions));
		return Collections.unmodifiableMap(result);
	}

	// Child-instance keywords clear the definition until a new reference is entered.
	private Object compile(JsonNode schema, int depth, String sameInstanceDefinition) {
		if (++nodes > 100_000 || depth > 64) {
			throw new IllegalStateException("OpenAPI runtime schema exceeds its node or depth limit");
		}
		if (schema.isBoolean()) {
			return schema.booleanValue();
		}
		if (!schema.isObject()) {
			throw new IllegalStateException("Expected an OpenAPI schema object or boolean");
		}
		Map<String, Object> result = new LinkedHashMap<>();
		if (schema.has("$ref")) {
			result.put("$ref", reference(schema.get("$ref"), depth, sameInstanceDefinition));
			if (openApi30) {
				return Map.copyOf(result);
			}
		}
		for (var property : schema.properties()) {
			String key = property.getKey();
			JsonNode value = property.getValue();
			if (UNSUPPORTED_KEYWORDS.contains(key)) {
				throw new IllegalStateException("Unsupported OpenAPI runtime schema keyword: " + key);
			}
			switch (key) {
				case "$ref", "$defs", "definitions" -> {
				}
				case "properties", "patternProperties" -> result.put(key, compileMap(value, depth + 1, null));
				case "dependentSchemas" -> result.put(key, compileMap(value, depth + 1, sameInstanceDefinition));
				case "allOf", "anyOf", "oneOf" ->
					result.put(key, compileList(value, depth + 1, sameInstanceDefinition));
				case "prefixItems" -> result.put(key, compileList(value, depth + 1, null));
				case "items", "additionalProperties", "unevaluatedProperties", "unevaluatedItems", "contains",
						"propertyNames", "contentSchema" ->
					result.put(key, compile(value, depth + 1, null));
				case "not", "if", "then", "else" -> result.put(key, compile(value, depth + 1, sameInstanceDefinition));
				default -> result.put(key, mapper.convertValue(value, Object.class));
			}
		}
		if (openApi30) {
			normalizeOpenApi30(result);
		}
		return Collections.unmodifiableMap(result);
	}

	private Map<String, Object> compileMap(JsonNode source, int depth, String sameInstanceDefinition) {
		if (!source.isObject()) {
			throw new IllegalStateException("Expected a map of OpenAPI schemas");
		}
		Map<String, Object> result = new LinkedHashMap<>();
		source.properties()
			.forEach(entry -> result.put(entry.getKey(), compile(entry.getValue(), depth, sameInstanceDefinition)));
		return Collections.unmodifiableMap(result);
	}

	private List<Object> compileList(JsonNode source, int depth, String sameInstanceDefinition) {
		if (!source.isArray()) {
			throw new IllegalStateException("Expected an array of OpenAPI schemas");
		}
		List<Object> result = new ArrayList<>();
		source.forEach(child -> result.add(compile(child, depth, sameInstanceDefinition)));
		return List.copyOf(result);
	}

	private String reference(JsonNode reference, int depth, String sameInstanceDefinition) {
		if (!reference.isString() || !reference.asString().startsWith("#/")) {
			throw new IllegalStateException("Runtime schema references must point inside the OpenAPI document");
		}
		String pointer = UriUtils.decode(reference.asString().substring(1), StandardCharsets.UTF_8);
		String name = names.get(pointer);
		if (name == null) {
			name = "schema" + names.size();
			names.put(pointer, name);
			JsonNode target = document.at(pointer);
			if (target.isMissingNode()) {
				throw new IllegalStateException("Unresolved local OpenAPI schema reference: " + pointer);
			}
			definitions.put(name, compile(target, depth + 1, name));
		}
		if (sameInstanceDefinition != null) {
			sameInstanceReferences.computeIfAbsent(sameInstanceDefinition, ignored -> new LinkedHashSet<>()).add(name);
		}
		return "#/$defs/" + name;
	}

	private void checkReferenceCycles() {
		Map<String, Integer> incoming = new LinkedHashMap<>();
		definitions.keySet().forEach(name -> incoming.put(name, 0));
		sameInstanceReferences.values()
			.forEach(edges -> edges.forEach(target -> incoming.merge(target, 1, Integer::sum)));
		var ready = new ArrayDeque<String>();
		incoming.forEach((name, count) -> {
			if (count == 0) {
				ready.addLast(name);
			}
		});
		int visited = 0;
		while (!ready.isEmpty()) {
			String name = ready.removeFirst();
			visited++;
			for (String target : sameInstanceReferences.getOrDefault(name, Set.of())) {
				if (incoming.merge(target, -1, Integer::sum) == 0) {
					ready.addLast(target);
				}
			}
		}
		if (visited != definitions.size()) {
			throw new IllegalStateException("OpenAPI schema reference cycle does not descend into the argument");
		}
	}

	private static void normalizeOpenApi30(Map<String, Object> result) {
		if (Boolean.TRUE.equals(result.remove("nullable")) && result.get("type") instanceof String type
				&& !"null".equals(type)) {
			result.put("type", List.of(type, "null"));
		}
		normalizeExclusive(result, "minimum", "exclusiveMinimum");
		normalizeExclusive(result, "maximum", "exclusiveMaximum");
	}

	private static void normalizeExclusive(Map<String, Object> result, String inclusive, String exclusive) {
		if (result.get(exclusive) instanceof Boolean enabled) {
			result.remove(exclusive);
			if (enabled) {
				Object bound = result.remove(inclusive);
				if (!(bound instanceof Number)) {
					throw new IllegalStateException("OpenAPI exclusive bound requires " + inclusive);
				}
				result.put(exclusive, bound);
			}
		}
	}

}
