package org.arrowcast.apilink.connector.openapi;

import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Deque;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.web.util.UriUtils;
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

    private static final Set<String> NUMERIC_BOUND_KEYWORDS = Set.of(
            "minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum"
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
        if (schemaNode == null || !schemaNode.isObject()) {
            return Map.of("type", "object");
        }
        // Always enforce local-only $ref invariant even at MAX_DEPTH so external $refs fail boot closed
        if (schemaNode.has("$ref")) {
            String ref = schemaNode.get("$ref").asString();
            validateLocalRef(ref);
            if (depth >= MAX_DEPTH || !activeRefs.add(ref)) {
                return fallbackObject(schemaNode);
            }
            try {
                JsonNode target = lookupJsonPointer(rootDoc, ref);
                Map<String, Object> resolved = compactInternal(target, rootDoc, depth + 1, activeRefs, toolName, fieldPath);
                if (schemaNode.has("description") && schemaNode.get("description").isString()) {
                    Map<String, Object> withSiblingDesc = new LinkedHashMap<>(resolved);
                    addDescriptionIfPresent(schemaNode, withSiblingDesc);
                    return Collections.unmodifiableMap(withSiblingDesc);
                }
                return resolved;
            } finally {
                activeRefs.remove(ref);
            }
        }
        if (depth >= MAX_DEPTH) {
            return fallbackObject(schemaNode);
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

        Object resolvedType = normalizeType(schemaNode);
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
            if (NUMERIC_BOUND_KEYWORDS.contains(keyword)) {
                continue;
            }
            if (schemaNode.has(keyword) && !schemaNode.get(keyword).isNull()) {
                out.put(keyword, toPlainJavaValue(schemaNode.get(keyword)));
            }
        }
        applyNumericBounds(schemaNode, out);

        if (schemaNode.has("default") && !schemaNode.get("default").isNull()
                && schemaNode.get("default").isValueNode()) {
            out.put("default", toPlainJavaValue(schemaNode.get("default")));
        }

        copyObjectConstraints(schemaNode, out, rootDoc, depth, activeRefs, toolName, fieldPath);

        if (schemaNode.has("items")) {
            JsonNode itemsNode = schemaNode.get("items");
            if (itemsNode.isObject()) {
                String itemPath = fieldPath.isEmpty() ? "[]" : fieldPath + "[]";
                out.put("items", compactInternal(itemsNode, rootDoc, depth + 1, activeRefs, toolName, itemPath));
            }
        }

        if (out.isEmpty()) {
            out.put("type", "object");
        }
        return Collections.unmodifiableMap(out);
    }

    private void copyObjectConstraints(
            JsonNode schemaNode,
            Map<String, Object> out,
            JsonNode rootDoc,
            int depth,
            Set<String> activeRefs,
            String toolName,
            String fieldPath
    ) {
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

        if (schemaNode.has("additionalProperties")) {
            JsonNode ap = schemaNode.get("additionalProperties");
            if (ap.isBoolean()) {
                out.put("additionalProperties", ap.booleanValue());
            } else if (ap.isObject()) {
                out.put("additionalProperties", compactInternal(
                        ap, rootDoc, depth + 1, activeRefs, toolName, fieldPath + ".*"));
            }
        }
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
        Object resolvedType = null;
        String fallbackDescription = null;
        Map<String, Object> out = new LinkedHashMap<>();

        for (JsonNode member : schemaNode.get("allOf")) {
            Map<String, Object> compacted = compactInternal(
                    member, rootDoc, depth + 1, activeRefs, toolName, fieldPath);
            Object memberType = compacted.get("type");
            if (memberType != null && resolvedType == null) {
                resolvedType = memberType;
            }
            if (fallbackDescription == null && compacted.get("description") instanceof String desc && !desc.isEmpty()) {
                fallbackDescription = desc;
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
            for (String preservedKey : List.of("enum", "const", "items", "default", "oneOf", "anyOf", "discriminator")) {
                if (compacted.containsKey(preservedKey) && !out.containsKey(preservedKey)) {
                    out.put(preservedKey, compacted.get(preservedKey));
                }
            }
            if (compacted.containsKey("additionalProperties")) {
                Object memberAp = compacted.get("additionalProperties");
                if (Boolean.FALSE.equals(memberAp) || !out.containsKey("additionalProperties")) {
                    out.put("additionalProperties", memberAp);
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
                if (req.isString() && !req.asString().isBlank()) {
                    mergedRequired.add(req.asString());
                }
            }
        }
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
        if (schemaNode.has("default") && !schemaNode.get("default").isNull()
                && schemaNode.get("default").isValueNode()) {
            out.put("default", toPlainJavaValue(schemaNode.get("default")));
        }
        if (schemaNode.has("items") && schemaNode.get("items").isObject()) {
            String itemPath = fieldPath.isEmpty() ? "[]" : fieldPath + "[]";
            out.put("items", compactInternal(schemaNode.get("items"), rootDoc, depth + 1, activeRefs, toolName, itemPath));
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

        applyNumericBounds(schemaNode, out);

        if (!mergedProperties.isEmpty()) {
            out.put("type", "object");
        } else if (resolvedType != null) {
            out.put("type", resolvedType);
        } else if (out.containsKey("items")) {
            out.put("type", "array");
        } else if (!out.containsKey("oneOf") && !out.containsKey("anyOf")
                && !out.containsKey("enum") && !out.containsKey("const")) {
            out.put("type", "object");
        }
        addDescriptionIfPresent(schemaNode, out);
        if (!out.containsKey("description") && fallbackDescription != null) {
            out.put("description", fallbackDescription);
        }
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
        Object parentType = normalizeType(parentNode);
        if (parentType != null) {
            out.put("type", parentType);
        }
        out.put(unionKeyword, Collections.unmodifiableList(compactedBranches));
        addDescriptionIfPresent(parentNode, out);
        if (parentNode.has("discriminator") && parentNode.get("discriminator").isObject()) {
            JsonNode propName = parentNode.get("discriminator").get("propertyName");
            if (propName != null && propName.isString() && !propName.asString().isBlank()) {
                out.put("discriminator", Map.of("propertyName", propName.asString()));
            }
        }
        copyObjectConstraints(parentNode, out, rootDoc, depth, activeRefs, toolName, fieldPath);
        return Collections.unmodifiableMap(out);
    }

    private Object normalizeType(JsonNode schemaNode) {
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
                    String typeName = element.asString();
                    if (!nonNullTypes.contains(typeName)) {
                        nonNullTypes.add(typeName);
                    }
                }
            }
            if (nonNullTypes.isEmpty()) {
                return "object";
            }
            if (nonNullTypes.size() == 1) {
                return nonNullTypes.getFirst();
            }
            return List.copyOf(nonNullTypes);
        }
        return null;
    }

    private Map<String, Object> fallbackObject(JsonNode schemaNode) {
        rejectExternalRefsInSubtree(schemaNode);
        Map<String, Object> fallback = new LinkedHashMap<>();
        fallback.put("type", "object");
        addDescriptionIfPresent(schemaNode, fallback);
        return Collections.unmodifiableMap(fallback);
    }

    private static void rejectExternalRefsInSubtree(JsonNode root) {
        if (root == null || root.isMissingNode() || root.isNull()) {
            return;
        }
        Deque<JsonNode> stack = new ArrayDeque<>();
        stack.push(root);
        while (!stack.isEmpty()) {
            JsonNode current = stack.pop();
            if (current.isObject()) {
                JsonNode refNode = current.get("$ref");
                if (refNode != null && refNode.isString()) {
                    validateLocalRef(refNode.asString());
                }
                for (Map.Entry<String, JsonNode> entry : current.properties()) {
                    JsonNode child = entry.getValue();
                    if (child != null && (child.isObject() || child.isArray())) {
                        stack.push(child);
                    }
                }
            } else if (current.isArray()) {
                for (JsonNode element : current) {
                    if (element != null && (element.isObject() || element.isArray())) {
                        stack.push(element);
                    }
                }
            }
        }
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
            String decodedSegment;
            try {
                decodedSegment = UriUtils.decode(segments[i], StandardCharsets.UTF_8);
            } catch (IllegalArgumentException ex) {
                throw new IllegalStateException("Malformed percent-encoding in OpenAPI $ref pointer: " + ref, ex);
            }
            String unescaped = decodedSegment.replace("~1", "/").replace("~0", "~");
            if (current == null || current.isMissingNode()) {
                break;
            }
            if (current.isArray()) {
                try {
                    int idx = Integer.parseInt(unescaped);
                    current = idx >= 0 && idx < current.size() ? current.get(idx) : null;
                } catch (NumberFormatException ex) {
                    current = null;
                }
            } else {
                current = current.path(unescaped);
            }
        }
        if (current == null || current.isMissingNode() || current.isNull()) {
            throw new IllegalStateException("Unresolvable local OpenAPI $ref pointer: " + ref);
        }
        return current;
    }

    private static void applyNumericBounds(JsonNode schemaNode, Map<String, Object> out) {
        applyNumericBound(schemaNode, "minimum", "exclusiveMinimum", out);
        applyNumericBound(schemaNode, "maximum", "exclusiveMaximum", out);
    }

    private static void applyNumericBound(
            JsonNode schemaNode,
            String inclusiveKeyword,
            String exclusiveKeyword,
            Map<String, Object> out
    ) {
        JsonNode inclusiveNode = schemaNode.get(inclusiveKeyword);
        JsonNode exclusiveNode = schemaNode.get(exclusiveKeyword);
        boolean hasNumericInclusive = inclusiveNode != null && inclusiveNode.isNumber();

        if (exclusiveNode != null && exclusiveNode.isBoolean()) {
            // OAS 3.0 (Draft 4) boolean exclusiveMinimum/exclusiveMaximum -> Draft 2020-12 numeric form
            if (exclusiveNode.booleanValue()) {
                if (hasNumericInclusive) {
                    out.remove(inclusiveKeyword);
                    out.put(exclusiveKeyword, toPlainJavaValue(inclusiveNode));
                } else if (out.containsKey(inclusiveKeyword)) {
                    Object existing = out.remove(inclusiveKeyword);
                    out.put(exclusiveKeyword, existing);
                }
            } else if (hasNumericInclusive) {
                out.put(inclusiveKeyword, toPlainJavaValue(inclusiveNode));
            }
            return;
        }

        if (hasNumericInclusive) {
            out.put(inclusiveKeyword, toPlainJavaValue(inclusiveNode));
        }
        if (exclusiveNode != null && exclusiveNode.isNumber()) {
            out.put(exclusiveKeyword, toPlainJavaValue(exclusiveNode));
        }
    }

    private static Object toPlainJavaValue(JsonNode node) {
        return toPlainJavaValue(node, 0);
    }

    private static Object toPlainJavaValue(JsonNode node, int depth) {
        if (node == null || node.isNull() || node.isMissingNode()) {
            return null;
        }
        if (node.isString()) {
            return node.asString();
        }
        if (node.isBoolean()) {
            return node.booleanValue();
        }
        if (node.isIntegralNumber()) {
            return node.canConvertToLong() ? node.longValue() : node.bigIntegerValue();
        }
        if (node.isFloatingPointNumber()) {
            return node.doubleValue();
        }
        if (depth >= MAX_DEPTH) {
            return Map.of();
        }
        if (node.isArray()) {
            List<Object> list = new ArrayList<>();
            for (JsonNode element : node) {
                list.add(toPlainJavaValue(element, depth + 1));
            }
            return Collections.unmodifiableList(list);
        }
        if (node.isObject()) {
            Map<String, Object> map = new LinkedHashMap<>();
            for (Map.Entry<String, JsonNode> entry : node.properties()) {
                map.put(entry.getKey(), toPlainJavaValue(entry.getValue(), depth + 1));
            }
            return Collections.unmodifiableMap(map);
        }
        return node.asString();
    }
}
