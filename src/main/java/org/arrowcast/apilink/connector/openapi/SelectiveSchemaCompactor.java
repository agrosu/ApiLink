package org.arrowcast.apilink.connector.openapi;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import tools.jackson.databind.JsonNode;

/**
 * Pure Jackson 3 ({@link JsonNode}) OpenAPI 3.0 / 3.1 schema compactor executed strictly
 * on allowlisted active operations at startup:
 * <ul>
 *     <li>Enforces local-only {@code #/} {@code $ref} pointers (rejecting external URLs/files at boot).</li>
 *     <li>Caps recursion at {@code maxDepth = 8} with {@code {"type": "object"}} fallback on cycles/depth.</li>
 *     <li>Merges {@code allOf} sub-schemas, normalizes OAS 3.1 {@code type: ["T", "null"]} arrays,
 *         collapses single-branch nullable {@code anyOf}/{@code oneOf} unions, and preserves bounded
 *         multi-branch {@code oneOf}/{@code anyOf} unions up to {@value #MAX_UNION_BRANCHES} branches.</li>
 *     <li>Strips {@code examples}/{@code externalDocs} and truncates descriptions to {@code maxDescriptionChars}.</li>
 * </ul>
 */
public final class SelectiveSchemaCompactor {

    public static final int MAX_DEPTH = 8;
    public static final int MAX_UNION_BRANCHES = 8;

    private static final Logger log = LoggerFactory.getLogger(SelectiveSchemaCompactor.class);

    private static final Set<String> PASS_THROUGH_SCALAR_KEYWORDS = Set.of(
            "format", "pattern", "minimum", "maximum",
            "exclusiveMinimum", "exclusiveMaximum",
            "minLength", "maxLength", "minItems", "maxItems",
            "uniqueItems", "multipleOf", "minProperties", "maxProperties"
    );

    private final int maxDescriptionChars;

    public SelectiveSchemaCompactor(int maxDescriptionChars) {
        if (maxDescriptionChars <= 0) {
            throw new IllegalArgumentException("maxDescriptionChars must be > 0");
        }
        this.maxDescriptionChars = maxDescriptionChars;
    }

    public Map<String, Object> compact(JsonNode schemaNode, JsonNode rootDoc) {
        return compact(schemaNode, rootDoc, "", "");
    }

    public Map<String, Object> compact(JsonNode schemaNode, JsonNode rootDoc, String toolName, String fieldPath) {
        Objects.requireNonNull(rootDoc, "rootDoc must not be null");
        if (schemaNode == null || schemaNode.isMissingNode() || schemaNode.isNull()) {
            return Map.of("type", "object");
        }
        return compactInternal(
                schemaNode,
                rootDoc,
                0,
                new HashSet<>(),
                toolName == null ? "" : toolName,
                fieldPath == null ? "" : fieldPath
        );
    }

    /**
     * Resolves a local {@code #/} {@code $ref} chain on any OpenAPI node (e.g., parameter,
     * requestBody, or schema), failing closed if any external/non-local reference is encountered.
     */
    public JsonNode resolveLocalRef(JsonNode node, JsonNode rootDoc) {
        if (node == null || !node.isObject() || !node.has("$ref")) {
            return node;
        }
        Set<String> seen = new HashSet<>();
        JsonNode current = node;
        while (current != null && current.isObject() && current.has("$ref")) {
            String ref = current.get("$ref").asString();
            validateLocalRef(ref);
            if (!seen.add(ref)) {
                throw new IllegalStateException("Circular non-schema $ref detected: " + ref);
            }
            current = lookupJsonPointer(rootDoc, ref);
        }
        return current;
    }

    public String truncateDescription(String description) {
        if (description == null || description.isBlank()) {
            return "";
        }
        String normalized = description.replaceAll("\\s+", " ").trim();
        if (normalized.length() <= maxDescriptionChars) {
            return normalized;
        }
        if (maxDescriptionChars <= 3) {
            return normalized.substring(0, maxDescriptionChars);
        }
        return normalized.substring(0, maxDescriptionChars - 3) + "...";
    }

    private Map<String, Object> compactInternal(
            JsonNode schemaNode,
            JsonNode rootDoc,
            int depth,
            Set<String> activeRefs,
            String toolName,
            String fieldPath
    ) {
        if (depth >= MAX_DEPTH) {
            return fallbackObject(schemaNode);
        }
        if (schemaNode == null || !schemaNode.isObject()) {
            return Map.of("type", "object");
        }

        if (schemaNode.has("$ref")) {
            String ref = schemaNode.get("$ref").asString();
            validateLocalRef(ref);
            if (!activeRefs.add(ref)) {
                return fallbackObject(schemaNode);
            }
            try {
                JsonNode target = lookupJsonPointer(rootDoc, ref);
                return compactInternal(target, rootDoc, depth + 1, activeRefs, toolName, fieldPath);
            } finally {
                activeRefs.remove(ref);
            }
        }

        if (schemaNode.has("allOf") && schemaNode.get("allOf").isArray()) {
            return compactAllOf(schemaNode, rootDoc, depth, activeRefs, toolName, fieldPath);
        }

        if (schemaNode.has("anyOf") && schemaNode.get("anyOf").isArray()) {
            return compactUnion(schemaNode, "anyOf", schemaNode.get("anyOf"), rootDoc, depth, activeRefs, toolName, fieldPath);
        }

        if (schemaNode.has("oneOf") && schemaNode.get("oneOf").isArray()) {
            return compactUnion(schemaNode, "oneOf", schemaNode.get("oneOf"), rootDoc, depth, activeRefs, toolName, fieldPath);
        }

        Map<String, Object> out = new LinkedHashMap<>();

        String resolvedType = normalizeType(schemaNode);
        if (resolvedType != null) {
            out.put("type", resolvedType);
        } else if (schemaNode.has("properties")) {
            out.put("type", "object");
        } else if (schemaNode.has("items")) {
            out.put("type", "array");
        }

        addDescriptionIfPresent(schemaNode, out);

        if (schemaNode.has("enum") && schemaNode.get("enum").isArray()) {
            List<Object> enumValues = new ArrayList<>();
            for (JsonNode item : schemaNode.get("enum")) {
                if (!item.isNull()) {
                    enumValues.add(toPlainJavaValue(item));
                }
            }
            if (!enumValues.isEmpty()) {
                out.put("enum", Collections.unmodifiableList(enumValues));
            }
        }

        if (schemaNode.has("const") && !schemaNode.get("const").isNull()) {
            out.put("const", toPlainJavaValue(schemaNode.get("const")));
        }

        for (String keyword : PASS_THROUGH_SCALAR_KEYWORDS) {
            if (schemaNode.has(keyword) && !schemaNode.get(keyword).isNull()) {
                out.put(keyword, toPlainJavaValue(schemaNode.get(keyword)));
            }
        }

        if (schemaNode.has("default") && !schemaNode.get("default").isNull()
                && schemaNode.get("default").isValueNode()) {
            out.put("default", toPlainJavaValue(schemaNode.get("default")));
        }

        if (schemaNode.has("properties") && schemaNode.get("properties").isObject()) {
            Map<String, Object> props = new LinkedHashMap<>();
            for (Map.Entry<String, JsonNode> entry : schemaNode.get("properties").properties()) {
                String childPath = fieldPath.isEmpty() ? entry.getKey() : fieldPath + "." + entry.getKey();
                props.put(entry.getKey(), compactInternal(
                        entry.getValue(), rootDoc, depth + 1, activeRefs, toolName, childPath));
            }
            out.put("properties", Collections.unmodifiableMap(props));
        }

        if (schemaNode.has("required") && schemaNode.get("required").isArray()) {
            List<String> required = new ArrayList<>();
            for (JsonNode req : schemaNode.get("required")) {
                if (req.isString() && !req.asString().isBlank()) {
                    required.add(req.asString());
                }
            }
            if (!required.isEmpty()) {
                out.put("required", Collections.unmodifiableList(required));
            }
        }

        if (schemaNode.has("items")) {
            JsonNode itemsNode = schemaNode.get("items");
            if (itemsNode.isObject()) {
                String itemPath = fieldPath.isEmpty() ? "[]" : fieldPath + "[]";
                out.put("items", compactInternal(itemsNode, rootDoc, depth + 1, activeRefs, toolName, itemPath));
            }
        }

        if (schemaNode.has("additionalProperties")) {
            JsonNode ap = schemaNode.get("additionalProperties");
            if (ap.isBoolean()) {
                out.put("additionalProperties", ap.booleanValue());
            } else if (ap.isObject()) {
                out.put("additionalProperties", compactInternal(
                        ap, rootDoc, depth + 1, activeRefs, toolName, fieldPath + ".*"));
            }
        }

        if (out.isEmpty()) {
            out.put("type", "object");
        }
        return Collections.unmodifiableMap(out);
    }

    private Map<String, Object> compactAllOf(
            JsonNode schemaNode,
            JsonNode rootDoc,
            int depth,
            Set<String> activeRefs,
            String toolName,
            String fieldPath
    ) {
        Map<String, Object> mergedProperties = new LinkedHashMap<>();
        Set<String> mergedRequired = new LinkedHashSet<>();
        String resolvedType = null;
        Map<String, Object> out = new LinkedHashMap<>();

        for (JsonNode member : schemaNode.get("allOf")) {
            Map<String, Object> compacted = compactInternal(
                    member, rootDoc, depth + 1, activeRefs, toolName, fieldPath);
            Object memberType = compacted.get("type");
            if (memberType instanceof String s && resolvedType == null) {
                resolvedType = s;
            }
            Object memberProps = compacted.get("properties");
            if (memberProps instanceof Map<?, ?> propMap) {
                for (Map.Entry<?, ?> e : propMap.entrySet()) {
                    mergedProperties.put(String.valueOf(e.getKey()), e.getValue());
                }
            }
            Object memberReq = compacted.get("required");
            if (memberReq instanceof List<?> reqList) {
                for (Object r : reqList) {
                    mergedRequired.add(String.valueOf(r));
                }
            }
            for (String keyword : PASS_THROUGH_SCALAR_KEYWORDS) {
                if (compacted.containsKey(keyword) && !out.containsKey(keyword)) {
                    out.put(keyword, compacted.get(keyword));
                }
            }
        }

        if (schemaNode.has("properties") && schemaNode.get("properties").isObject()) {
            for (Map.Entry<String, JsonNode> entry : schemaNode.get("properties").properties()) {
                String childPath = fieldPath.isEmpty() ? entry.getKey() : fieldPath + "." + entry.getKey();
                mergedProperties.put(entry.getKey(), compactInternal(
                        entry.getValue(), rootDoc, depth + 1, activeRefs, toolName, childPath));
            }
        }
        if (schemaNode.has("required") && schemaNode.get("required").isArray()) {
            for (JsonNode req : schemaNode.get("required")) {
                if (req.isString()) {
                    mergedRequired.add(req.asString());
                }
            }
        }

        out.put("type", !mergedProperties.isEmpty() ? "object" : (resolvedType != null ? resolvedType : "object"));
        addDescriptionIfPresent(schemaNode, out);
        if (!mergedProperties.isEmpty()) {
            out.put("properties", Collections.unmodifiableMap(mergedProperties));
        }
        if (!mergedRequired.isEmpty()) {
            out.put("required", List.copyOf(mergedRequired));
        }
        return Collections.unmodifiableMap(out);
    }

    private Map<String, Object> compactUnion(
            JsonNode parentNode,
            String unionKeyword,
            JsonNode unionArray,
            JsonNode rootDoc,
            int depth,
            Set<String> activeRefs,
            String toolName,
            String fieldPath
    ) {
        List<JsonNode> nonNullBranches = new ArrayList<>();
        for (JsonNode branch : unionArray) {
            if (!isNullSchema(branch)) {
                nonNullBranches.add(branch);
            }
        }
        if (nonNullBranches.isEmpty()) {
            return fallbackObject(parentNode);
        }
        if (nonNullBranches.size() == 1) {
            Map<String, Object> compacted = new LinkedHashMap<>(
                    compactInternal(nonNullBranches.getFirst(), rootDoc, depth + 1, activeRefs, toolName, fieldPath));
            if (!compacted.containsKey("description")) {
                addDescriptionIfPresent(parentNode, compacted);
            }
            return Collections.unmodifiableMap(compacted);
        }
        if (nonNullBranches.size() > MAX_UNION_BRANCHES || depth + 1 >= MAX_DEPTH) {
            log.atWarn()
                    .addKeyValue("tool_name", toolName)
                    .addKeyValue("field_path", fieldPath)
                    .addKeyValue("union_keyword", unionKeyword)
                    .addKeyValue("branch_count", nonNullBranches.size())
                    .addKeyValue("depth", depth)
                    .log("OpenAPI union schema exceeded branch or depth cap; falling back to generic object schema");
            return fallbackObject(parentNode);
        }

        List<Map<String, Object>> compactedBranches = new ArrayList<>(nonNullBranches.size());
        for (int i = 0; i < nonNullBranches.size(); i++) {
            String branchPath = fieldPath.isEmpty()
                    ? unionKeyword + "[" + i + "]"
                    : fieldPath + "." + unionKeyword + "[" + i + "]";
            compactedBranches.add(compactInternal(
                    nonNullBranches.get(i), rootDoc, depth + 1, activeRefs, toolName, branchPath));
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put(unionKeyword, Collections.unmodifiableList(compactedBranches));
        addDescriptionIfPresent(parentNode, out);
        if (parentNode.has("discriminator") && parentNode.get("discriminator").isObject()) {
            JsonNode propName = parentNode.get("discriminator").get("propertyName");
            if (propName != null && propName.isString() && !propName.asString().isBlank()) {
                out.put("discriminator", Map.of("propertyName", propName.asString()));
            }
        }
        return Collections.unmodifiableMap(out);
    }

    private String normalizeType(JsonNode schemaNode) {
        if (!schemaNode.has("type") || schemaNode.get("type").isNull()) {
            return null;
        }
        JsonNode typeNode = schemaNode.get("type");
        if (typeNode.isString()) {
            return typeNode.asString();
        }
        if (typeNode.isArray()) {
            List<String> nonNullTypes = new ArrayList<>();
            for (JsonNode element : typeNode) {
                if (element.isString() && !"null".equals(element.asString())) {
                    nonNullTypes.add(element.asString());
                }
            }
            if (nonNullTypes.size() == 1) {
                return nonNullTypes.getFirst();
            }
            return "object";
        }
        return null;
    }

    private Map<String, Object> fallbackObject(JsonNode schemaNode) {
        Map<String, Object> fallback = new LinkedHashMap<>();
        fallback.put("type", "object");
        addDescriptionIfPresent(schemaNode, fallback);
        return Collections.unmodifiableMap(fallback);
    }

    private void addDescriptionIfPresent(JsonNode schemaNode, Map<String, Object> target) {
        if (schemaNode != null && schemaNode.isObject() && schemaNode.has("description")
                && schemaNode.get("description").isString()) {
            String truncated = truncateDescription(schemaNode.get("description").asString());
            if (!truncated.isEmpty()) {
                target.put("description", truncated);
            }
        }
    }

    private static boolean isNullSchema(JsonNode node) {
        if (node == null || !node.isObject()) {
            return false;
        }
        JsonNode type = node.get("type");
        return type != null && type.isString() && "null".equals(type.asString());
    }

    private static void validateLocalRef(String ref) {
        if (ref == null || !ref.startsWith("#/")) {
            throw new IllegalStateException(
                    "Non-local OpenAPI $ref is forbidden (only local '#/' pointers are permitted): " + ref);
        }
    }

    private static JsonNode lookupJsonPointer(JsonNode rootDoc, String ref) {
        String pointerPath = ref.substring(1); // strip leading '#'
        String[] segments = pointerPath.split("/", -1);
        JsonNode current = rootDoc;
        for (int i = 1; i < segments.length; i++) {
            String unescaped = segments[i].replace("~1", "/").replace("~0", "~");
            if (current == null || current.isMissingNode()) {
                break;
            }
            current = current.path(unescaped);
        }
        if (current == null || current.isMissingNode() || current.isNull()) {
            throw new IllegalStateException("Unresolvable local OpenAPI $ref pointer: " + ref);
        }
        return current;
    }

    private static Object toPlainJavaValue(JsonNode node) {
        if (node.isString()) {
            return node.asString();
        }
        if (node.isBoolean()) {
            return node.booleanValue();
        }
        if (node.isIntegralNumber()) {
            return node.longValue();
        }
        if (node.isFloatingPointNumber()) {
            return node.doubleValue();
        }
        return node.asString();
    }
}
