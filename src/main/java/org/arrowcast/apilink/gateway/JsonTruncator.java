package org.arrowcast.apilink.gateway;

import java.util.Map;
import java.util.Objects;

import org.arrowcast.apilink.spi.ApiLinkException;
import org.springframework.stereotype.Component;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.ObjectNode;
import tools.jackson.databind.node.StringNode;

/**
 * Structural Jackson 3 {@link JsonNode} truncator executed strictly <em>before</em> PII redaction.
 * Targets {@code maxReturnBytes} with 10% headroom so redaction mask expansion and wrapper metadata
 * fit within the final cap. Non-truncatable single objects or elements exceeding the cap fail closed
 * with {@link ApiLinkException.ErrorCode#RESPONSE_TOO_LARGE}.
 */
@Component
public class JsonTruncator {

    public static final String TRUNCATION_HINT = "Narrow query filters to retrieve fewer items.";
    public static final String PAGINATION_NOTICE =
            "Items were truncated from this page; reduce your page-size query parameter instead of advancing upstream pagination cursors to avoid skipping omitted items.";
    public static final int MAX_PRESERVED_STRING_CHARS = 256;
    public static final int MAX_PRESERVED_FIELDS_BYTES = 2_048;
    private static final int MAX_PRESERVED_OBJECT_DEPTH = 2;
    private static final double HEADROOM_FACTOR = 0.90;

    private final ObjectMapper objectMapper;

    public JsonTruncator(ObjectMapper objectMapper) {
        this.objectMapper = Objects.requireNonNull(objectMapper, "objectMapper must not be null");
    }

    public TruncationOutcome truncate(JsonNode rootNode, int maxReturnBytes) {
        Objects.requireNonNull(rootNode, "rootNode must not be null");
        if (maxReturnBytes <= 0) {
            throw new IllegalArgumentException("maxReturnBytes must be > 0");
        }

        int targetBytes = Math.min(maxReturnBytes, Math.max(256, (int) Math.floor(maxReturnBytes * HEADROOM_FACTOR)));
        int currentBytes = serializedLength(rootNode);
        if (currentBytes <= targetBytes) {
            return new TruncationOutcome(rootNode, false, -1, -1, null);
        }

        TruncatableTarget target = findTruncatableTarget(rootNode);
        if (target == null || target.array().isEmpty()) {
            throw ApiLinkException.responseTooLarge(
                    "Upstream JSON response exceeds max-response-return-bytes (" + maxReturnBytes
                            + ") and cannot be structurally truncated");
        }

        return truncateArrayToBudget(
                target.array(), targetBytes, maxReturnBytes, target.array().size(),
                target.sourceField(), target.preservedFields());
    }

    /**
     * Re-checks a post-redaction node against the hard {@code maxReturnBytes} ceiling. If redaction
     * mask expansion pushed a truncated wrapper slightly over {@code maxReturnBytes}, trims trailing
     * elements from {@code data} until it fits or fails closed with {@code RESPONSE_TOO_LARGE}.
     */
    public String enforceFinalBudget(JsonNode node, boolean alreadyTruncated, int maxReturnBytes) {
        return enforceFinalBudgetWithStatus(node, alreadyTruncated, maxReturnBytes).json();
    }

    /**
     * Same as {@link #enforceFinalBudget(JsonNode, boolean, int)}, returning both the final JSON
     * payload and whether truncation occurred (including newly triggered post-redaction truncation).
     */
    public FinalBudgetResult enforceFinalBudgetWithStatus(JsonNode node, boolean alreadyTruncated, int maxReturnBytes) {
        String compact = objectMapper.writeValueAsString(node);
        int byteLen = compact.getBytes(java.nio.charset.StandardCharsets.UTF_8).length;
        if (byteLen <= maxReturnBytes) {
            return new FinalBudgetResult(compact, alreadyTruncated);
        }

        if (alreadyTruncated && node instanceof ObjectNode wrapper && wrapper.get("data") instanceof ArrayNode data) {
            int totalCount = wrapper.has("totalCount") ? wrapper.get("totalCount").intValue() : data.size();
            String sourceField = (wrapper.has("sourceField") && wrapper.get("sourceField").isString())
                    ? wrapper.get("sourceField").asString()
                    : null;
            ObjectNode preservedFields = (wrapper.get("preservedFields") instanceof ObjectNode pf && !pf.isEmpty())
                    ? pf
                    : null;
            TruncationOutcome retrimmed = truncateArrayToBudget(
                    data, maxReturnBytes, maxReturnBytes, totalCount, sourceField, preservedFields);
            return new FinalBudgetResult(objectMapper.writeValueAsString(retrimmed.node()), true);
        }

        if (!alreadyTruncated) {
            TruncatableTarget target = findTruncatableTarget(node);
            if (target != null && !target.array().isEmpty()) {
                TruncationOutcome trimmed = truncateArrayToBudget(
                        target.array(), maxReturnBytes, maxReturnBytes, target.array().size(),
                        target.sourceField(), target.preservedFields());
                return new FinalBudgetResult(objectMapper.writeValueAsString(trimmed.node()), true);
            }
        }

        throw ApiLinkException.responseTooLarge(
                "Final redacted response exceeds max-response-return-bytes (" + maxReturnBytes + ")");
    }

    private TruncatableTarget findTruncatableTarget(JsonNode rootNode) {
        if (rootNode instanceof ArrayNode arrayNode) {
            return new TruncatableTarget(arrayNode, null, null);
        }
        if (rootNode instanceof ObjectNode objectNode) {
            String largestKey = null;
            ArrayNode largest = null;
            int largestBytes = -1;
            for (Map.Entry<String, JsonNode> entry : objectNode.properties()) {
                if (entry.getValue() instanceof ArrayNode arr && !arr.isEmpty()) {
                    int size = serializedLength(arr);
                    if (size > largestBytes) {
                        largestBytes = size;
                        largest = arr;
                        largestKey = entry.getKey();
                    }
                }
            }
            if (largest == null) {
                return null;
            }
            ObjectNode preservedFields = extractBoundedScalarSiblings(objectNode, largestKey);
            return new TruncatableTarget(largest, largestKey, preservedFields);
        }
        return null;
    }

    private ObjectNode extractBoundedScalarSiblings(ObjectNode rootObject, String excludedKey) {
        ObjectNode preserved = objectMapper.createObjectNode();
        int currentBytes = 2; // "{}"
        for (Map.Entry<String, JsonNode> entry : rootObject.properties()) {
            String key = entry.getKey();
            if (key.equals(excludedKey)) {
                continue;
            }
            JsonNode value = entry.getValue();
            int commaBytes = preserved.isEmpty() ? 0 : 1;
            int keyOverhead = serializedLength(StringNode.valueOf(key)) + 1 + commaBytes;
            int remainingForValue = MAX_PRESERVED_FIELDS_BYTES - currentBytes - keyOverhead;
            if (remainingForValue < 2) {
                if (MAX_PRESERVED_FIELDS_BYTES - currentBytes < 6) {
                    break;
                }
                continue;
            }

            JsonNode candidate;
            if (isEligiblePreservedScalar(value)) {
                candidate = value;
            } else if (value instanceof ObjectNode nestedObj) {
                candidate = extractBoundedNestedObject(nestedObj, 1, remainingForValue);
                if (candidate == null) {
                    continue;
                }
            } else {
                continue;
            }

            int valueBytes = serializedLength(candidate);
            if (valueBytes > remainingForValue) {
                continue;
            }
            preserved.set(key, candidate);
            currentBytes += keyOverhead + valueBytes;
        }
        return preserved.isEmpty() ? null : preserved;
    }

    private ObjectNode extractBoundedNestedObject(ObjectNode source, int depth, int maxBytes) {
        if (depth > MAX_PRESERVED_OBJECT_DEPTH || maxBytes < 2) {
            return null;
        }
        ObjectNode out = objectMapper.createObjectNode();
        int currentBytes = 2; // "{}"
        for (Map.Entry<String, JsonNode> entry : source.properties()) {
            String key = entry.getKey();
            JsonNode value = entry.getValue();
            int commaBytes = out.isEmpty() ? 0 : 1;
            int keyOverhead = serializedLength(StringNode.valueOf(key)) + 1 + commaBytes;
            int remainingForValue = maxBytes - currentBytes - keyOverhead;
            if (remainingForValue < 2) {
                if (maxBytes - currentBytes < 6) {
                    break;
                }
                continue;
            }

            JsonNode candidate;
            if (isEligiblePreservedScalar(value)) {
                candidate = value;
            } else if (depth < MAX_PRESERVED_OBJECT_DEPTH && value instanceof ObjectNode childObj) {
                candidate = extractBoundedNestedObject(childObj, depth + 1, remainingForValue);
                if (candidate == null) {
                    continue;
                }
            } else {
                continue;
            }

            int valueBytes = serializedLength(candidate);
            if (valueBytes > remainingForValue) {
                continue;
            }
            out.set(key, candidate);
            currentBytes += keyOverhead + valueBytes;
        }
        return out.isEmpty() ? null : out;
    }

    private static boolean isEligiblePreservedScalar(JsonNode value) {
        if (value == null || value.isNull() || value.isMissingNode()) {
            return false;
        }
        if (value.isString()) {
            return value.asString().length() <= MAX_PRESERVED_STRING_CHARS;
        }
        return value.isBoolean() || value.isNumber();
    }

    private TruncationOutcome truncateArrayToBudget(
            ArrayNode source,
            int budgetBytes,
            int maxReturnBytes,
            int totalCount,
            String sourceField,
            ObjectNode preservedFields
    ) {
        int low = 1;
        int high = source.size();
        ObjectNode bestWrapper = null;
        int bestCount = 0;

        while (low <= high) {
            int mid = low + ((high - low) / 2);
            ObjectNode candidate = buildWrapper(source, mid, totalCount, sourceField, preservedFields);
            int bytes = serializedLength(candidate);
            if (bytes <= budgetBytes) {
                bestWrapper = candidate;
                bestCount = mid;
                low = mid + 1;
            } else {
                high = mid - 1;
            }
        }

        if (bestWrapper == null || bestCount == 0) {
            throw ApiLinkException.responseTooLarge(
                    "Single array element exceeds max-response-return-bytes (" + maxReturnBytes + ")");
        }
        return new TruncationOutcome(bestWrapper, true, bestCount, totalCount, sourceField);
    }

    private ObjectNode buildWrapper(
            ArrayNode source,
            int count,
            int totalCount,
            String sourceField,
            ObjectNode preservedFields
    ) {
        ObjectNode wrapper = objectMapper.createObjectNode();
        ArrayNode slice = objectMapper.createArrayNode();
        for (int i = 0; i < count; i++) {
            slice.add(source.get(i));
        }
        wrapper.set("data", slice);
        wrapper.put("truncated", true);
        wrapper.put("returnedCount", count);
        wrapper.put("totalCount", totalCount);
        wrapper.put("hint", TRUNCATION_HINT);
        if (count < totalCount) {
            wrapper.put("paginationNotice", PAGINATION_NOTICE);
        }
        if (sourceField != null && !sourceField.isEmpty()) {
            wrapper.put("sourceField", sourceField);
        }
        if (preservedFields != null && !preservedFields.isEmpty()) {
            wrapper.set("preservedFields", preservedFields);
        }
        return wrapper;
    }

    private int serializedLength(JsonNode node) {
        return objectMapper.writeValueAsBytes(node).length;
    }

    private record TruncatableTarget(
            ArrayNode array,
            String sourceField,
            ObjectNode preservedFields
    ) {
    }

    public record TruncationOutcome(
            JsonNode node,
            boolean truncated,
            int returnedCount,
            int totalCount,
            String sourceField
    ) {
        public TruncationOutcome(JsonNode node, boolean truncated, int returnedCount, int totalCount) {
            this(node, truncated, returnedCount, totalCount, null);
        }
    }

    public record FinalBudgetResult(String json, boolean truncated) {
    }
}
