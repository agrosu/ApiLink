package org.arrowcast.apilink.gateway;

import java.util.Map;
import java.util.Objects;

import org.arrowcast.apilink.spi.ApiLinkException;
import org.springframework.stereotype.Component;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.ObjectNode;

/**
 * Structural Jackson 3 {@link JsonNode} truncator executed strictly <em>before</em> PII redaction.
 * Targets {@code maxReturnBytes} with 10% headroom so redaction mask expansion and wrapper metadata
 * fit within the final cap. Non-truncatable single objects or elements exceeding the cap fail closed
 * with {@link ApiLinkException.ErrorCode#RESPONSE_TOO_LARGE}.
 */
@Component
public class JsonTruncator {

    public static final String TRUNCATION_HINT = "Narrow query filters to retrieve fewer items.";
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

        int targetBytes = Math.max(256, (int) Math.floor(maxReturnBytes * HEADROOM_FACTOR));
        int currentBytes = serializedLength(rootNode);
        if (currentBytes <= targetBytes) {
            return new TruncationOutcome(rootNode, false, -1, -1);
        }

        ArrayNode candidateArray = findTruncatableArray(rootNode);
        if (candidateArray == null || candidateArray.isEmpty()) {
            throw ApiLinkException.responseTooLarge(
                    "Upstream JSON response exceeds max-response-return-bytes (" + maxReturnBytes
                            + ") and cannot be structurally truncated");
        }

        return truncateArrayToBudget(candidateArray, targetBytes, maxReturnBytes);
    }

    /**
     * Re-checks a post-redaction node against the hard {@code maxReturnBytes} ceiling. If redaction
     * mask expansion pushed a truncated wrapper slightly over {@code maxReturnBytes}, trims trailing
     * elements from {@code data} until it fits or fails closed with {@code RESPONSE_TOO_LARGE}.
     */
    public String enforceFinalBudget(JsonNode node, boolean alreadyTruncated, int maxReturnBytes) {
        String compact = objectMapper.writeValueAsString(node);
        int byteLen = compact.getBytes(java.nio.charset.StandardCharsets.UTF_8).length;
        if (byteLen <= maxReturnBytes) {
            return compact;
        }

        if (alreadyTruncated && node instanceof ObjectNode wrapper && wrapper.get("data") instanceof ArrayNode data) {
            int totalCount = wrapper.has("totalCount") ? wrapper.get("totalCount").intValue() : data.size();
            TruncationOutcome retrimmed = truncateArrayToBudget(data, maxReturnBytes, maxReturnBytes, totalCount);
            return objectMapper.writeValueAsString(retrimmed.node());
        }

        if (!alreadyTruncated) {
            ArrayNode candidate = findTruncatableArray(node);
            if (candidate != null && !candidate.isEmpty()) {
                TruncationOutcome trimmed = truncateArrayToBudget(candidate, maxReturnBytes, maxReturnBytes);
                return objectMapper.writeValueAsString(trimmed.node());
            }
        }

        throw ApiLinkException.responseTooLarge(
                "Final redacted response exceeds max-response-return-bytes (" + maxReturnBytes + ")");
    }

    private ArrayNode findTruncatableArray(JsonNode rootNode) {
        if (rootNode instanceof ArrayNode arrayNode) {
            return arrayNode;
        }
        if (rootNode instanceof ObjectNode objectNode) {
            ArrayNode largest = null;
            int largestBytes = -1;
            for (Map.Entry<String, JsonNode> entry : objectNode.properties()) {
                if (entry.getValue() instanceof ArrayNode arr && !arr.isEmpty()) {
                    int size = serializedLength(arr);
                    if (size > largestBytes) {
                        largestBytes = size;
                        largest = arr;
                    }
                }
            }
            return largest;
        }
        return null;
    }

    private TruncationOutcome truncateArrayToBudget(ArrayNode source, int budgetBytes, int maxReturnBytes) {
        return truncateArrayToBudget(source, budgetBytes, maxReturnBytes, source.size());
    }

    private TruncationOutcome truncateArrayToBudget(
            ArrayNode source,
            int budgetBytes,
            int maxReturnBytes,
            int totalCount
    ) {
        int low = 1;
        int high = source.size();
        ObjectNode bestWrapper = null;
        int bestCount = 0;

        while (low <= high) {
            int mid = low + ((high - low) / 2);
            ObjectNode candidate = buildWrapper(source, mid, totalCount);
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
        return new TruncationOutcome(bestWrapper, true, bestCount, totalCount);
    }

    private ObjectNode buildWrapper(ArrayNode source, int count, int totalCount) {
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
        return wrapper;
    }

    private int serializedLength(JsonNode node) {
        return objectMapper.writeValueAsBytes(node).length;
    }

    public record TruncationOutcome(
            JsonNode node,
            boolean truncated,
            int returnedCount,
            int totalCount
    ) {
    }
}
