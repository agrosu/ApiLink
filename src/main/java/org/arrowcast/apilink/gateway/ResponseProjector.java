package org.arrowcast.apilink.gateway;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.regex.Pattern;

import org.arrowcast.apilink.config.ApiLinkProperties;
import org.arrowcast.apilink.spi.ApiLinkException;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/**
 * Linear-time declarative response field projector executing on parsed {@code 2xx}
 * {@link JsonNode} payloads strictly <em>before</em> {@link JsonTruncator} and
 * {@link PiiRedactor}. Always constructs a fresh tree without mutating the input node
 * and fails closed with {@link ApiLinkException.ErrorCode#REDACTION_FAILED} on depth
 * breaches or unexpected errors.
 */
@Component
public class ResponseProjector {

    public static final Pattern PATH_PATTERN =
            Pattern.compile("^(\\[\\]\\.|[a-zA-Z0-9_$-]+(\\[\\])?\\.)*[a-zA-Z0-9_$-]+$");
    public static final int MAX_PATH_DEPTH = 16;
    public static final int MAX_PATHS_PER_TOOL = 64;
    public static final int MAX_RECURSION_DEPTH = 64;

    private final Map<String, CompiledProjection> projectionsByToolName;

    @Autowired
    public ResponseProjector(ApiLinkProperties properties) {
        Objects.requireNonNull(properties, "properties must not be null");
        Map<String, CompiledProjection> compiled = new LinkedHashMap<>();
        for (Map.Entry<String, ApiLinkProperties.ServiceConfig> serviceEntry : properties.services().entrySet()) {
            ApiLinkProperties.ServiceConfig service = serviceEntry.getValue();
            if (service == null || service.expose() == null || service.expose().responseProjections().isEmpty()) {
                continue;
            }
            for (Map.Entry<String, ApiLinkProperties.ResponseProjectionConfig> entry
                    : service.expose().responseProjections().entrySet()) {
                String toolName = entry.getKey();
                ApiLinkProperties.ResponseProjectionConfig cfg = entry.getValue();
                if (toolName == null || toolName.isBlank() || cfg == null) {
                    continue;
                }
                compiled.put(toolName, compile(toolName, cfg));
            }
        }
        this.projectionsByToolName = Collections.unmodifiableMap(compiled);
    }

    public ResponseProjector(Map<String, ApiLinkProperties.ResponseProjectionConfig> configsByToolName) {
        Objects.requireNonNull(configsByToolName, "configsByToolName must not be null");
        Map<String, CompiledProjection> compiled = new LinkedHashMap<>();
        for (Map.Entry<String, ApiLinkProperties.ResponseProjectionConfig> entry : configsByToolName.entrySet()) {
            compiled.put(entry.getKey(), compile(entry.getKey(), entry.getValue()));
        }
        this.projectionsByToolName = Collections.unmodifiableMap(compiled);
    }

    public boolean hasProjection(String toolName) {
        return toolName != null && projectionsByToolName.containsKey(toolName);
    }

    public ProjectionResult project(String toolName, JsonNode rootNode) {
        Objects.requireNonNull(rootNode, "rootNode must not be null");
        CompiledProjection projection = toolName == null ? null : projectionsByToolName.get(toolName);
        if (projection == null) {
            return new ProjectionResult(rootNode, false);
        }
        try {
            JsonNode projected = projection.mode() == Mode.INCLUDE
                    ? projectIncludeRoot(rootNode, projection.root())
                    : projectExcludeRoot(rootNode, projection.root());
            return new ProjectionResult(projected, true);
        } catch (ApiLinkException ex) {
            throw ex;
        } catch (RuntimeException ex) {
            throw ApiLinkException.redactionFailed("Unexpected failure during response projection", ex);
        }
    }

    public static CompiledProjection compile(String toolName, ApiLinkProperties.ResponseProjectionConfig config) {
        if (toolName == null || toolName.isBlank()) {
            throw new IllegalArgumentException("Projection toolName must not be blank");
        }
        if (config == null) {
            throw new IllegalArgumentException("Projection config for '" + toolName + "' must not be null");
        }
        boolean hasInclude = !config.includeFields().isEmpty();
        boolean hasExclude = !config.excludeFields().isEmpty();
        if (hasInclude == hasExclude) {
            throw new IllegalArgumentException(
                    "Projection for '" + toolName + "' must specify exactly one of include-fields or exclude-fields");
        }
        Mode mode = hasInclude ? Mode.INCLUDE : Mode.EXCLUDE;
        List<String> paths = hasInclude ? config.includeFields() : config.excludeFields();
        if (paths.size() > MAX_PATHS_PER_TOOL) {
            throw new IllegalArgumentException(
                    "Projection for '" + toolName + "' exceeds maximum of " + MAX_PATHS_PER_TOOL + " paths");
        }

        MutableTrieNode root = new MutableTrieNode();
        for (String rawPath : paths) {
            validatePath(toolName, rawPath);
            insertPath(root, rawPath);
        }
        return new CompiledProjection(mode, root.freeze());
    }

    public static String validatePathError(String rawPath) {
        if (rawPath == null || rawPath.isBlank()) {
            return "must not be blank";
        }
        if (!PATH_PATTERN.matcher(rawPath).matches()) {
            return "'" + rawPath + "' does not match allowed projection path syntax";
        }
        String[] segments = rawPath.split("\\.");
        if (segments.length > MAX_PATH_DEPTH) {
            return "'" + rawPath + "' exceeds maximum projection depth of " + MAX_PATH_DEPTH;
        }
        return null;
    }

    private static void validatePath(String toolName, String rawPath) {
        String error = validatePathError(rawPath);
        if (error != null) {
            throw new IllegalArgumentException("Invalid projection path for '" + toolName + "': " + error);
        }
    }

    private static void insertPath(MutableTrieNode root, String path) {
        String[] segments = path.split("\\.");
        MutableTrieNode cursor = root;
        for (int i = 0; i < segments.length; i++) {
            String segment = segments[i];
            if ("[]".equals(segment)) {
                cursor = cursor.getOrCreateArrayChild();
            } else if (segment.endsWith("[]")) {
                String key = segment.substring(0, segment.length() - 2);
                cursor = cursor.getOrCreateObjectChild(key).getOrCreateArrayChild();
            } else {
                cursor = cursor.getOrCreateObjectChild(segment);
            }
            if (i == segments.length - 1) {
                cursor.terminal = true;
            }
        }
    }

    private JsonNode projectIncludeRoot(JsonNode rootNode, TrieNode trie) {
        if (rootNode.isNull() || rootNode.isMissingNode()) {
            return rootNode;
        }
        if (rootNode instanceof ObjectNode objectNode) {
            return projectIncludeObject(objectNode, trie, 0);
        }
        if (rootNode instanceof ArrayNode arrayNode) {
            if (trie.arrayChild() == null) {
                return JsonNodeFactory.instance.arrayNode();
            }
            return projectIncludeArray(arrayNode, trie.arrayChild(), 0);
        }
        // Non-null root primitive under include-fields yields {}
        return JsonNodeFactory.instance.objectNode();
    }

    private ObjectNode projectIncludeObject(ObjectNode source, TrieNode trie, int depth) {
        checkDepth(depth);
        ObjectNode out = JsonNodeFactory.instance.objectNode();
        if (trie.objectChildren().isEmpty()) {
            return out;
        }
        for (Map.Entry<String, JsonNode> entry : source.properties()) {
            String key = entry.getKey();
            TrieNode childTrie = trie.objectChildren().get(key);
            if (childTrie == null) {
                continue;
            }
            JsonNode val = entry.getValue();
            if (childTrie.terminal()) {
                out.set(key, deepCloneBounded(val, depth + 1));
                continue;
            }
            if (val instanceof ObjectNode nestedObj && !childTrie.objectChildren().isEmpty()) {
                ObjectNode projectedNested = projectIncludeObject(nestedObj, childTrie, depth + 1);
                if (!projectedNested.isEmpty()) {
                    out.set(key, projectedNested);
                }
            } else if (val instanceof ArrayNode nestedArr && childTrie.arrayChild() != null) {
                out.set(key, projectIncludeArray(nestedArr, childTrie.arrayChild(), depth + 1));
            }
            // Type mismatches safely skip the non-matching branch
        }
        return out;
    }

    private ArrayNode projectIncludeArray(ArrayNode source, TrieNode elemTrie, int depth) {
        checkDepth(depth);
        ArrayNode out = JsonNodeFactory.instance.arrayNode();
        for (JsonNode elem : source) {
            if (elemTrie.terminal()) {
                out.add(deepCloneBounded(elem, depth + 1));
            } else if (elem instanceof ObjectNode objElem) {
                // Always emit an object (even {}) to preserve array cardinality
                out.add(projectIncludeObject(objElem, elemTrie, depth + 1));
            } else if (elem instanceof ArrayNode arrElem && elemTrie.arrayChild() != null) {
                out.add(projectIncludeArray(arrElem, elemTrie.arrayChild(), depth + 1));
            }
            // Non-matching element types are safely skipped
        }
        return out;
    }

    private JsonNode projectExcludeRoot(JsonNode rootNode, TrieNode trie) {
        if (rootNode.isNull() || rootNode.isMissingNode()) {
            return rootNode;
        }
        if (rootNode instanceof ObjectNode objectNode) {
            return projectExcludeObject(objectNode, trie, 0);
        }
        if (rootNode instanceof ArrayNode arrayNode) {
            if (trie.arrayChild() == null) {
                return deepCloneBounded(arrayNode, 0);
            }
            return projectExcludeArray(arrayNode, trie.arrayChild(), 0);
        }
        return rootNode;
    }

    private ObjectNode projectExcludeObject(ObjectNode source, TrieNode trie, int depth) {
        checkDepth(depth);
        ObjectNode out = JsonNodeFactory.instance.objectNode();
        for (Map.Entry<String, JsonNode> entry : source.properties()) {
            String key = entry.getKey();
            TrieNode childTrie = trie.objectChildren().get(key);
            JsonNode val = entry.getValue();
            if (childTrie == null) {
                out.set(key, deepCloneBounded(val, depth + 1));
                continue;
            }
            if (childTrie.terminal()) {
                continue;
            }
            if (val instanceof ObjectNode nestedObj && !childTrie.objectChildren().isEmpty()) {
                out.set(key, projectExcludeObject(nestedObj, childTrie, depth + 1));
            } else if (val instanceof ArrayNode nestedArr && childTrie.arrayChild() != null) {
                out.set(key, projectExcludeArray(nestedArr, childTrie.arrayChild(), depth + 1));
            } else {
                out.set(key, deepCloneBounded(val, depth + 1));
            }
        }
        return out;
    }

    private ArrayNode projectExcludeArray(ArrayNode source, TrieNode elemTrie, int depth) {
        checkDepth(depth);
        ArrayNode out = JsonNodeFactory.instance.arrayNode();
        for (JsonNode elem : source) {
            if (elemTrie.terminal()) {
                continue;
            }
            if (elem instanceof ObjectNode objElem && !elemTrie.objectChildren().isEmpty()) {
                out.add(projectExcludeObject(objElem, elemTrie, depth + 1));
            } else if (elem instanceof ArrayNode arrElem && elemTrie.arrayChild() != null) {
                out.add(projectExcludeArray(arrElem, elemTrie.arrayChild(), depth + 1));
            } else {
                out.add(deepCloneBounded(elem, depth + 1));
            }
        }
        return out;
    }

    private JsonNode deepCloneBounded(JsonNode node, int depth) {
        checkDepth(depth);
        if (node == null || node.isNull() || node.isMissingNode()) {
            return node;
        }
        if (node instanceof ObjectNode objectNode) {
            ObjectNode copy = JsonNodeFactory.instance.objectNode();
            for (Map.Entry<String, JsonNode> entry : objectNode.properties()) {
                copy.set(entry.getKey(), deepCloneBounded(entry.getValue(), depth + 1));
            }
            return copy;
        }
        if (node instanceof ArrayNode arrayNode) {
            ArrayNode copy = JsonNodeFactory.instance.arrayNode();
            for (JsonNode elem : arrayNode) {
                copy.add(deepCloneBounded(elem, depth + 1));
            }
            return copy;
        }
        return node;
    }

    private static void checkDepth(int depth) {
        if (depth > MAX_RECURSION_DEPTH) {
            throw ApiLinkException.redactionFailed(
                    "JSON nesting depth exceeded maximum projection limit (" + MAX_RECURSION_DEPTH + ")", null);
        }
    }

    public enum Mode {
        INCLUDE,
        EXCLUDE
    }

    public record ProjectionResult(JsonNode node, boolean projected) {
    }

    public record CompiledProjection(Mode mode, TrieNode root) {
    }

    public record TrieNode(
            boolean terminal,
            Map<String, TrieNode> objectChildren,
            TrieNode arrayChild
    ) {
        public TrieNode {
            objectChildren = objectChildren == null ? Map.of() : Collections.unmodifiableMap(objectChildren);
        }
    }

    private static final class MutableTrieNode {
        boolean terminal;
        final Map<String, MutableTrieNode> objectChildren = new LinkedHashMap<>();
        MutableTrieNode arrayChild;

        MutableTrieNode getOrCreateObjectChild(String key) {
            return objectChildren.computeIfAbsent(key, ignored -> new MutableTrieNode());
        }

        MutableTrieNode getOrCreateArrayChild() {
            if (arrayChild == null) {
                arrayChild = new MutableTrieNode();
            }
            return arrayChild;
        }

        TrieNode freeze() {
            Map<String, TrieNode> frozenChildren = new LinkedHashMap<>(objectChildren.size());
            for (Map.Entry<String, MutableTrieNode> entry : objectChildren.entrySet()) {
                frozenChildren.put(entry.getKey(), entry.getValue().freeze());
            }
            return new TrieNode(terminal, frozenChildren, arrayChild == null ? null : arrayChild.freeze());
        }
    }
}
