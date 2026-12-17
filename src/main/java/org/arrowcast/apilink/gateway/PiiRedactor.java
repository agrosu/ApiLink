package org.arrowcast.apilink.gateway;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.stream.Collectors;

import com.google.re2j.Matcher;
import com.google.re2j.Pattern;
import org.arrowcast.apilink.config.ApiLinkProperties;
import org.arrowcast.apilink.spi.ApiLinkException;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;
import tools.jackson.databind.node.StringNode;

/**
 * Linear-time Google RE2J PII redactor traversing Jackson 3 {@link JsonNode} trees
 * (max recursion depth 64). Redacts case-insensitive {@code field-names} across string and
 * non-string values, scans object keys and string leaves against built-in and custom RE2J
 * patterns, and fails closed with {@link ApiLinkException.ErrorCode#REDACTION_FAILED} on
 * depth breaches or unexpected errors.
 */
@Component
public class PiiRedactor {

    public static final int MAX_DEPTH = 64;

    private static final Map<String, String> BUILT_IN_PATTERN_SPECS = Map.of(
            "email", "(?i)[a-z0-9._%+\\-]+@[a-z0-9.\\-]+\\.[a-z]{2,}",
            "phone", "(?:\\+\\d{1,3}[\\s.\\-]?(?:\\(\\d{1,4}\\)[\\s.\\-]?)?\\d{2,4}[\\s.\\-]\\d{3,4}(?:[\\s.\\-]\\d{2,4})?|\\+[1-9]\\d{6,14}\\b|\\(\\d{3}\\)[\\s.\\-]?\\d{3}[\\s.\\-]\\d{4}|\\b\\d{3}[\\s.\\-]\\d{3}[\\s.\\-]\\d{4}\\b)",
            "jwt", "eyJ[A-Za-z0-9_\\-]{10,}\\.[A-Za-z0-9_\\-]{10,}\\.[A-Za-z0-9_\\-]{10,}",
            "bearer", "(?i)\\bBearer\\s+[A-Za-z0-9\\-._~+/]+=*"
    );

    private final CompiledRedactionPolicy defaultPolicy;
    private final Map<String, CompiledRedactionPolicy> policiesByService;

    @Autowired
    public PiiRedactor(ApiLinkProperties properties) {
        Objects.requireNonNull(properties, "properties must not be null");
        ApiLinkProperties.PiiRedactionProperties baseConfig = properties.defaults().piiRedaction();
        this.defaultPolicy = compilePolicy(baseConfig, null);

        Map<String, CompiledRedactionPolicy> perService = new LinkedHashMap<>();
        for (Map.Entry<String, ApiLinkProperties.ServiceConfig> entry : properties.services().entrySet()) {
            ApiLinkProperties.ServiceConfig service = entry.getValue();
            ApiLinkProperties.ServicePiiRedactionOverride override =
                    service != null ? service.piiRedaction() : null;
            if (override != null
                    && (!override.extraFieldNames().isEmpty() || !override.extraCustomRe2jPatterns().isEmpty())) {
                perService.put(entry.getKey(), compilePolicy(baseConfig, override));
            } else {
                perService.put(entry.getKey(), defaultPolicy);
            }
        }
        this.policiesByService = Collections.unmodifiableMap(perService);
    }

    public PiiRedactor(ApiLinkProperties.PiiRedactionProperties config) {
        this.defaultPolicy = compilePolicy(Objects.requireNonNull(config, "config must not be null"), null);
        this.policiesByService = Map.of();
    }

    private static CompiledRedactionPolicy compilePolicy(
            ApiLinkProperties.PiiRedactionProperties config,
            ApiLinkProperties.ServicePiiRedactionOverride override
    ) {
        boolean enabled = Boolean.TRUE.equals(config.enabled());
        String mask = config.mask() == null || config.mask().isEmpty() ? "[REDACTED]" : config.mask();

        List<String> combinedFields = new ArrayList<>(config.fieldNames());
        if (override != null) {
            combinedFields.addAll(override.extraFieldNames());
        }
        List<List<String>> sensitiveSegmentSequences = combinedFields.stream()
                .filter(f -> f != null && !f.isBlank())
                .map(PiiRedactor::splitIdentifierSegments)
                .filter(segments -> !segments.isEmpty())
                .toList();

        Set<String> normalizedExcludedFields = config.excludeFieldNames().stream()
                .filter(f -> f != null && !f.isBlank())
                .map(PiiRedactor::normalizeIdentifier)
                .filter(s -> !s.isEmpty())
                .collect(Collectors.toUnmodifiableSet());

        List<Pattern> compiled = new ArrayList<>();
        for (String name : config.builtInPatterns()) {
            if (name == null || name.isBlank()) {
                continue;
            }
            String expr = BUILT_IN_PATTERN_SPECS.get(name.trim().toLowerCase(Locale.ROOT));
            if (expr == null) {
                throw new IllegalArgumentException("Unknown built-in PII redaction pattern: " + name);
            }
            compiled.add(Pattern.compile(expr));
        }
        for (Map.Entry<String, String> custom : config.customRe2jPatterns().entrySet()) {
            if (custom.getValue() != null && !custom.getValue().isBlank()) {
                compiled.add(Pattern.compile(custom.getValue()));
            }
        }
        if (override != null) {
            for (Map.Entry<String, String> extra : override.extraCustomRe2jPatterns().entrySet()) {
                if (extra.getValue() != null && !extra.getValue().isBlank()) {
                    compiled.add(Pattern.compile(extra.getValue()));
                }
            }
        }
        return new CompiledRedactionPolicy(
                enabled, mask, sensitiveSegmentSequences, normalizedExcludedFields, List.copyOf(compiled));
    }

    public RedactionResult redact(JsonNode rootNode) {
        return redact(null, rootNode, null);
    }

    /**
     * Redacts a {@link JsonNode} tree using the default global policy.
     */
    public RedactionResult redact(JsonNode rootNode, String truncatedSourceField) {
        return redact(null, rootNode, truncatedSourceField);
    }

    public RedactionResult redact(String serviceId, JsonNode rootNode) {
        return redact(serviceId, rootNode, null);
    }

    /**
     * Redacts a {@link JsonNode} tree using the pre-compiled policy for {@code serviceId}
     * (falling back to the global default policy). When {@code truncatedSourceField} is provided
     * (from a {@link JsonTruncator} wrapper whose top-level array was moved under {@code "data"})
     * and matches a configured sensitive field name, the root {@code "data"} property is redacted
     * as a sensitive field so truncation cannot bypass field-name redaction.
     */
    public RedactionResult redact(String serviceId, JsonNode rootNode, String truncatedSourceField) {
        Objects.requireNonNull(rootNode, "rootNode must not be null");
        CompiledRedactionPolicy policy = policyFor(serviceId);
        if (!policy.enabled()) {
            return new RedactionResult(rootNode, 0);
        }
        try {
            RedactionCounter counter = new RedactionCounter();
            boolean redactRootData = truncatedSourceField != null
                    && !truncatedSourceField.isEmpty()
                    && isSensitiveFieldName(policy, truncatedSourceField);
            JsonNode sanitized = walk(policy, rootNode, 0, counter, redactRootData);
            return new RedactionResult(sanitized, counter.count);
        } catch (ApiLinkException ex) {
            throw ex;
        } catch (RuntimeException ex) {
            throw ApiLinkException.redactionFailed("Unexpected failure during PII redaction", ex);
        }
    }

    /**
     * Redacts an arbitrary short text string (e.g., sanitized upstream error summary)
     * with compiled RE2J patterns using the default global policy.
     */
    public String redactText(String text) {
        return redactText(null, text);
    }

    /**
     * Redacts an arbitrary short text string with compiled RE2J patterns for {@code serviceId}.
     */
    public String redactText(String serviceId, String text) {
        CompiledRedactionPolicy policy = policyFor(serviceId);
        if (text == null || text.isEmpty() || !policy.enabled()) {
            return text == null ? "" : text;
        }
        try {
            RedactionCounter counter = new RedactionCounter();
            return applyPatterns(policy, text, counter);
        } catch (RuntimeException ex) {
            throw ApiLinkException.redactionFailed("Unexpected failure during text redaction", ex);
        }
    }

    private CompiledRedactionPolicy policyFor(String serviceId) {
        if (serviceId == null || serviceId.isEmpty()) {
            return defaultPolicy;
        }
        return policiesByService.getOrDefault(serviceId, defaultPolicy);
    }

    private JsonNode walk(
            CompiledRedactionPolicy policy,
            JsonNode node,
            int depth,
            RedactionCounter counter,
            boolean redactRootData
    ) {
        if (depth > MAX_DEPTH) {
            throw ApiLinkException.redactionFailed(
                    "JSON nesting depth exceeded maximum redaction limit (" + MAX_DEPTH + ")", null);
        }
        if (node == null || node.isNull() || node.isMissingNode()) {
            return node;
        }
        if (node instanceof ObjectNode objectNode) {
            ObjectNode result = JsonNodeFactory.instance.objectNode();
            for (Map.Entry<String, JsonNode> entry : objectNode.properties()) {
                String rawKey = entry.getKey();
                JsonNode rawVal = entry.getValue();

                boolean sensitiveField = isSensitiveFieldName(policy, rawKey)
                        || (depth == 0 && redactRootData && "data".equals(rawKey));
                String safeKey = applyPatterns(policy, rawKey, counter);
                String targetKey = safeKey;
                if (result.has(targetKey)) {
                    int suffix = 2;
                    while (result.has(safeKey + "_" + suffix)) {
                        suffix++;
                    }
                    targetKey = safeKey + "_" + suffix;
                }

                if (sensitiveField && rawVal != null && !rawVal.isNull()) {
                    result.set(targetKey, StringNode.valueOf(policy.mask()));
                    counter.count++;
                } else {
                    result.set(targetKey, walk(policy, rawVal, depth + 1, counter, false));
                }
            }
            return result;
        }
        if (node instanceof ArrayNode arrayNode) {
            ArrayNode result = JsonNodeFactory.instance.arrayNode();
            for (JsonNode element : arrayNode) {
                result.add(walk(policy, element, depth + 1, counter, false));
            }
            return result;
        }
        if (node.isString()) {
            String original = node.asString();
            String redacted = applyPatterns(policy, original, counter);
            return original.equals(redacted) ? node : StringNode.valueOf(redacted);
        }
        return node;
    }

    boolean isSensitiveFieldName(String fieldName) {
        return isSensitiveFieldName(defaultPolicy, fieldName);
    }

    private static boolean isSensitiveFieldName(CompiledRedactionPolicy policy, String fieldName) {
        if (fieldName == null || fieldName.isEmpty()) {
            return false;
        }
        String normalized = normalizeIdentifier(fieldName);
        if (normalized.isEmpty() || policy.normalizedExcludedFields().contains(normalized)) {
            return false;
        }
        List<String> segments = splitIdentifierSegments(fieldName);
        if (segments.isEmpty()) {
            return false;
        }
        for (List<String> sensitiveSeq : policy.sensitiveSegmentSequences()) {
            if (containsContiguousSubsequence(segments, sensitiveSeq)) {
                return true;
            }
        }
        return false;
    }

    static List<String> splitIdentifierSegments(String fieldName) {
        if (fieldName == null || fieldName.isEmpty()) {
            return List.of();
        }
        List<String> segments = new ArrayList<>();
        StringBuilder current = new StringBuilder();
        int len = fieldName.length();
        for (int i = 0; i < len; i++) {
            char ch = fieldName.charAt(i);
            if (!Character.isLetterOrDigit(ch)) {
                flushSegment(current, segments);
                continue;
            }
            if (!current.isEmpty()) {
                char prev = fieldName.charAt(i - 1);
                boolean letterDigitBoundary = Character.isLetter(prev) != Character.isLetter(ch);
                boolean camelBoundary = Character.isUpperCase(ch) && (
                        Character.isLowerCase(prev)
                                || (Character.isUpperCase(prev) && (i + 1 < len)
                                && Character.isLowerCase(fieldName.charAt(i + 1)))
                );
                if (letterDigitBoundary || camelBoundary) {
                    flushSegment(current, segments);
                }
            }
            current.append(Character.toLowerCase(ch));
        }
        flushSegment(current, segments);
        return List.copyOf(segments);
    }

    private static void flushSegment(StringBuilder current, List<String> segments) {
        if (!current.isEmpty()) {
            segments.add(current.toString());
            current.setLength(0);
        }
    }

    private static String normalizeIdentifier(String fieldName) {
        StringBuilder sb = new StringBuilder(fieldName.length());
        for (int i = 0; i < fieldName.length(); i++) {
            char ch = fieldName.charAt(i);
            if (Character.isLetterOrDigit(ch)) {
                sb.append(Character.toLowerCase(ch));
            }
        }
        return sb.toString();
    }

    private static boolean containsContiguousSubsequence(List<String> haystack, List<String> needle) {
        int needleSize = needle.size();
        int limit = haystack.size() - needleSize;
        if (needleSize == 0 || limit < 0) {
            return false;
        }
        for (int i = 0; i <= limit; i++) {
            boolean allMatch = true;
            for (int j = 0; j < needleSize; j++) {
                boolean allowPlural = (j == needleSize - 1);
                if (!segmentMatches(haystack.get(i + j), needle.get(j), allowPlural)) {
                    allMatch = false;
                    break;
                }
            }
            if (allMatch) {
                return true;
            }
        }
        return false;
    }

    private static boolean segmentMatches(String candidate, String target, boolean allowPlural) {
        if (candidate.equals(target)) {
            return true;
        }
        if (!allowPlural || target.length() < 3) {
            return false;
        }
        if (target.endsWith("s") || target.endsWith("x") || target.endsWith("ch") || target.endsWith("sh")) {
            return candidate.length() == target.length() + 2
                    && candidate.startsWith(target)
                    && candidate.endsWith("es");
        }
        return candidate.length() == target.length() + 1
                && candidate.startsWith(target)
                && candidate.endsWith("s");
    }

    private static String applyPatterns(CompiledRedactionPolicy policy, String input, RedactionCounter counter) {
        if (input == null || input.isEmpty() || policy.patterns().isEmpty()) {
            return input;
        }
        String current = input;
        for (Pattern pattern : policy.patterns()) {
            Matcher matcher = pattern.matcher(current);
            if (!matcher.find()) {
                continue;
            }
            StringBuilder sb = new StringBuilder(current.length());
            int lastEnd = 0;
            do {
                sb.append(current, lastEnd, matcher.start());
                sb.append(policy.mask());
                lastEnd = matcher.end();
                counter.count++;
            } while (matcher.find());
            sb.append(current, lastEnd, current.length());
            current = sb.toString();
        }
        return current;
    }

    private record CompiledRedactionPolicy(
            boolean enabled,
            String mask,
            List<List<String>> sensitiveSegmentSequences,
            Set<String> normalizedExcludedFields,
            List<Pattern> patterns
    ) {
    }

    private static final class RedactionCounter {
        int count = 0;
    }

    public record RedactionResult(JsonNode node, int redactionCount) {
    }
}
