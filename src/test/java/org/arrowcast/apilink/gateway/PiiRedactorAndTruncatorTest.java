package org.arrowcast.apilink.gateway;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.OptionalLong;

import io.github.bucket4j.TimeMeter;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import org.arrowcast.apilink.config.ApiLinkProperties;
import org.arrowcast.apilink.connector.openapi.OpenApiConnector;
import org.arrowcast.apilink.connector.openapi.OpenApiOperationSpec;
import org.arrowcast.apilink.spi.ActionType;
import org.arrowcast.apilink.spi.ApiLinkException;
import org.arrowcast.apilink.spi.CredentialProvider;
import org.arrowcast.apilink.spi.ExecutionContext;
import org.arrowcast.apilink.spi.OwnerServiceKey;
import org.arrowcast.apilink.spi.RateLimiter;
import org.arrowcast.apilink.spi.ToolCall;
import org.arrowcast.apilink.spi.ToolExecutionOutput;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.ObjectNode;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class PiiRedactorAndTruncatorTest {

    private final ObjectMapper objectMapper = new ObjectMapper();
    private final JsonTruncator truncator = new JsonTruncator(objectMapper);
    private final PiiRedactor redactor = new PiiRedactor(new ApiLinkProperties.PiiRedactionProperties(
            true,
            "[REDACTED]",
            List.of("email", "phone", "ssn", "password", "secret", "token", "authorization"),
            ApiLinkProperties.PiiRedactionProperties.DEFAULT_EXCLUDE_FIELD_NAMES,
            List.of("email", "phone", "jwt", "bearer"),
            Map.of("employee_id", "EMP-[0-9]{6}")
    ));

    @Test
    void truncatesBeforeRedactingSoDroppedTrailingElementsAreNotScanned() {
        ArrayNode items = objectMapper.createArrayNode();
        String padding = "x".repeat(400);
        for (int i = 0; i < 100; i++) {
            ObjectNode item = objectMapper.createObjectNode();
            item.put("id", "ord-" + i);
            item.put("email", "user" + i + "@example.com");
            item.put("pad", padding);
            items.add(item);
        }

        int maxReturnBytes = 16_384;
        JsonTruncator.TruncationOutcome truncated = truncator.truncate(items, maxReturnBytes);

        assertThat(truncated.truncated()).isTrue();
        assertThat(truncated.totalCount()).isEqualTo(100);
        assertThat(truncated.returnedCount()).isBetween(1, 50);

        PiiRedactor.RedactionResult redacted = redactor.redact(truncated.node());
        // Exactly 1 redacted field per surviving item (not all 100!)
        assertThat(redacted.redactionCount()).isEqualTo(truncated.returnedCount());

        String finalJson = truncator.enforceFinalBudget(redacted.node(), truncated.truncated(), maxReturnBytes);
        assertThat(finalJson.getBytes(StandardCharsets.UTF_8).length).isLessThanOrEqualTo(maxReturnBytes);
        assertThat(finalJson).contains("\"truncated\":true")
                .contains("\"returnedCount\":" + truncated.returnedCount())
                .contains("\"totalCount\":100")
                .contains("\"hint\":\"Narrow query filters to retrieve fewer items.\"")
                .doesNotContain("@example.com");
    }

    @Test
    void truncatesLargestArrayInsideTopLevelEnvelopeObjectAndPreservesPaginationSiblings() {
        ObjectNode envelope = objectMapper.createObjectNode();
        ArrayNode items = objectMapper.createArrayNode();
        String pad = "p".repeat(500);
        for (int i = 0; i < 60; i++) {
            ObjectNode row = objectMapper.createObjectNode();
            row.put("id", i);
            row.put("blob", pad);
            items.add(row);
        }
        envelope.set("items", items);
        envelope.put("totalCount", 60);
        envelope.put("nextCursor", "cur_page_2");
        envelope.put("nextPageToken", "tok_page_2");
        envelope.put("hasMore", true);
        envelope.put("ownerEmail", "alice@example.com");
        envelope.put("oversizedSibling", "z".repeat(400));
        ObjectNode nestedMeta = objectMapper.createObjectNode();
        nestedMeta.put("region", "us-east");
        envelope.set("nestedMeta", nestedMeta);

        int maxReturnBytes = 16_384;
        JsonTruncator.TruncationOutcome outcome = truncator.truncate(envelope, maxReturnBytes);
        assertThat(outcome.truncated()).isTrue();
        assertThat(outcome.returnedCount()).isGreaterThan(0).isLessThan(60);
        assertThat(outcome.node().get("data").isArray()).isTrue();
        assertThat(outcome.node().get("data").size()).isEqualTo(outcome.returnedCount());
        assertThat(outcome.node().get("sourceField").asString()).isEqualTo("items");

        JsonNode preservedBeforeRedaction = outcome.node().get("preservedFields");
        assertThat(preservedBeforeRedaction).isNotNull();
        assertThat(preservedBeforeRedaction.get("nextCursor").asString()).isEqualTo("cur_page_2");
        assertThat(preservedBeforeRedaction.get("nextPageToken").asString()).isEqualTo("tok_page_2");
        assertThat(preservedBeforeRedaction.get("hasMore").booleanValue()).isTrue();
        assertThat(preservedBeforeRedaction.get("totalCount").intValue()).isEqualTo(60);
        // Oversized strings (>256 chars) and nested objects must be dropped
        assertThat(preservedBeforeRedaction.has("oversizedSibling")).isFalse();
        assertThat(preservedBeforeRedaction.has("nestedMeta")).isFalse();

        // Redact after truncation and verify PII inside preservedFields is redacted while pagination tokens survive
        PiiRedactor.RedactionResult redacted = redactor.redact(outcome.node());
        String finalJson = truncator.enforceFinalBudget(redacted.node(), outcome.truncated(), maxReturnBytes);
        assertThat(finalJson.getBytes(StandardCharsets.UTF_8).length).isLessThanOrEqualTo(maxReturnBytes);

        JsonNode parsedFinal = objectMapper.readTree(finalJson);
        assertThat(parsedFinal.get("sourceField").asString()).isEqualTo("items");
        JsonNode preservedFinal = parsedFinal.get("preservedFields");
        assertThat(preservedFinal.get("nextCursor").asString()).isEqualTo("cur_page_2");
        assertThat(preservedFinal.get("nextPageToken").asString()).isEqualTo("tok_page_2");
        assertThat(preservedFinal.get("hasMore").booleanValue()).isTrue();
        assertThat(preservedFinal.get("ownerEmail").asString()).isEqualTo("[REDACTED]");
        assertThat(finalJson).doesNotContain("alice@example.com");
    }

    @Test
    void enforceFinalBudgetRetainsSourceFieldAndPreservedFieldsWhenReTrimmingAfterRedactionExpansion() {
        ObjectNode envelope = objectMapper.createObjectNode();
        ArrayNode items = objectMapper.createArrayNode();
        for (int i = 0; i < 900; i++) {
            ObjectNode row = objectMapper.createObjectNode();
            row.put("id", i);
            // Short value "a" expands to "[REDACTED]" (10 bytes) during PII redaction, forcing enforceFinalBudget to re-trim
            row.put("email", "a");
            items.add(row);
        }
        envelope.set("records", items);
        envelope.put("nextPageToken", "page_cursor_99");
        envelope.put("hasMore", true);

        int maxReturnBytes = 16_384;
        JsonTruncator.TruncationOutcome truncated = truncator.truncate(envelope, maxReturnBytes);
        assertThat(truncated.truncated()).isTrue();

        PiiRedactor.RedactionResult redacted = redactor.redact(truncated.node());
        String finalJson = truncator.enforceFinalBudget(redacted.node(), truncated.truncated(), maxReturnBytes);
        assertThat(finalJson.getBytes(StandardCharsets.UTF_8).length).isLessThanOrEqualTo(maxReturnBytes);

        JsonNode parsed = objectMapper.readTree(finalJson);
        assertThat(parsed.get("truncated").booleanValue()).isTrue();
        assertThat(parsed.get("sourceField").asString()).isEqualTo("records");
        assertThat(parsed.get("preservedFields").get("nextPageToken").asString()).isEqualTo("page_cursor_99");
        assertThat(parsed.get("preservedFields").get("hasMore").booleanValue()).isTrue();
        assertThat(parsed.get("returnedCount").intValue()).isEqualTo(parsed.get("data").size());
    }

    @Test
    void failsClosedWithResponseTooLargeOnOversizedNonArrayObject() {
        ObjectNode hugeObject = objectMapper.createObjectNode();
        hugeObject.put("id", "single-doc");
        hugeObject.put("content", "A".repeat(20_000));

        assertThatThrownBy(() -> truncator.truncate(hugeObject, 16_384))
                .isInstanceOf(ApiLinkException.class)
                .satisfies(ex -> assertThat(((ApiLinkException) ex).errorCode())
                        .isEqualTo(ApiLinkException.ErrorCode.RESPONSE_TOO_LARGE));
    }

    @Test
    void redactsSensitiveFieldNamesIncludingNonStringsObjectKeysAndRe2jPatterns() {
        ObjectNode root = objectMapper.createObjectNode();
        root.put("customerEmail", "alice@example.com");
        root.put("ssn", 123456789);
        root.put("secretPin", 9999);
        root.put("isSecretActive", true);
        ObjectNode nestedToken = objectMapper.createObjectNode();
        nestedToken.put("raw", "super-secret");
        root.set("authToken", nestedToken);
        root.put("notes", "Reach bob.smith@corp.io or +1-555-867-5309 using Bearer tok_abc123XYZ and JWT "
                + "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c "
                + "for EMP-424242");
        root.put("alice@example.com", "key-was-pii");
        root.put("orderDate", "2026-11-30");
        root.put("orderId", "ord-1001");

        PiiRedactor.RedactionResult result = redactor.redact(root);
        JsonNode out = result.node();

        assertThat(out.get("customerEmail").asString()).isEqualTo("[REDACTED]");
        assertThat(out.get("ssn").asString()).isEqualTo("[REDACTED]");
        assertThat(out.get("secretPin").asString()).isEqualTo("[REDACTED]");
        assertThat(out.get("isSecretActive").asString()).isEqualTo("[REDACTED]");
        assertThat(out.get("authToken").asString()).isEqualTo("[REDACTED]");
        assertThat(out.has("alice@example.com")).isFalse();
        assertThat(out.get("[REDACTED]").asString()).isEqualTo("key-was-pii");

        String notes = out.get("notes").asString();
        assertThat(notes)
                .doesNotContain("bob.smith@corp.io")
                .doesNotContain("555-867-5309")
                .doesNotContain("tok_abc123XYZ")
                .doesNotContain("eyJhbGciOiJIUzI1NiJ9")
                .doesNotContain("EMP-424242");

        // Non-PII fields preserved untouched
        assertThat(out.get("orderDate").asString()).isEqualTo("2026-11-30");
        assertThat(out.get("orderId").asString()).isEqualTo("ord-1001");
        assertThat(result.redactionCount()).isGreaterThanOrEqualTo(11);
    }

    @Test
    void avoidsFalsePositivesOnPaginationAndMetadataFieldsWhileRedactingTruePiiSegmentsAndValues() {
        ObjectNode root = objectMapper.createObjectNode();
        // Non-PII pagination & metadata fields that should NOT be redacted by name
        root.put("nextPageToken", "cursor_abc123");
        root.put("next_page_token", "cursor_snake_456");
        root.put("pageToken", "page_2");
        root.put("continuationToken", "cont_789");
        root.put("cursorToken", "cur_xyz");
        root.put("tokenCount", 42);
        root.put("maxTokens", 4096);
        root.put("emailVerified", true);
        root.put("phoneVerified", false);
        root.put("phoneType", "mobile");
        root.put("authorizationsEnabled", true);
        root.put("tokenizer", "cl100k_base");
        // Excluded field whose string value actually contains PII -> RE2J value scanner must STILL redact the email!
        root.put("nextPageToken", "cursor with leak alice@example.com");

        // True PII fields using camelCase, snake_case, and exact names that MUST still be redacted
        root.put("access_token", "ya29.secret");
        root.put("userEmail", "bob@example.com");
        root.put("customer_phone", "555-111-2222");
        root.put("passwordHash", "$2a$10$hash");
        root.put("clientSecret", "shhh");
        root.put("ssn", "123-45-6789");
        root.put("authorization", "Basic dXNlcjpwYXNz");

        PiiRedactor.RedactionResult result = redactor.redact(root);
        JsonNode out = result.node();

        // Excluded / non-segment fields preserved
        assertThat(out.get("next_page_token").asString()).isEqualTo("cursor_snake_456");
        assertThat(out.get("pageToken").asString()).isEqualTo("page_2");
        assertThat(out.get("continuationToken").asString()).isEqualTo("cont_789");
        assertThat(out.get("cursorToken").asString()).isEqualTo("cur_xyz");
        assertThat(out.get("tokenCount").intValue()).isEqualTo(42);
        assertThat(out.get("maxTokens").intValue()).isEqualTo(4096);
        assertThat(out.get("emailVerified").booleanValue()).isTrue();
        assertThat(out.get("phoneVerified").booleanValue()).isFalse();
        assertThat(out.get("phoneType").asString()).isEqualTo("mobile");
        assertThat(out.get("authorizationsEnabled").booleanValue()).isTrue();
        assertThat(out.get("tokenizer").asString()).isEqualTo("cl100k_base");

        // Value-level RE2J still catches PII inside an excluded field name
        assertThat(out.get("nextPageToken").asString())
                .isEqualTo("cursor with leak [REDACTED]")
                .doesNotContain("alice@example.com");

        // True PII fields redacted completely
        assertThat(out.get("access_token").asString()).isEqualTo("[REDACTED]");
        assertThat(out.get("userEmail").asString()).isEqualTo("[REDACTED]");
        assertThat(out.get("customer_phone").asString()).isEqualTo("[REDACTED]");
        assertThat(out.get("passwordHash").asString()).isEqualTo("[REDACTED]");
        assertThat(out.get("clientSecret").asString()).isEqualTo("[REDACTED]");
        assertThat(out.get("ssn").asString()).isEqualTo("[REDACTED]");
        assertThat(out.get("authorization").asString()).isEqualTo("[REDACTED]");
    }

    @Test
    void failsClosedWithRedactionFailedWhenJsonDepthExceedsMax64() {
        ObjectNode root = objectMapper.createObjectNode();
        ObjectNode cursor = root;
        for (int i = 0; i < 66; i++) {
            ObjectNode next = objectMapper.createObjectNode();
            cursor.set("n", next);
            cursor = next;
        }
        cursor.put("leaf", "ok");

        assertThatThrownBy(() -> redactor.redact(root))
                .isInstanceOf(ApiLinkException.class)
                .satisfies(ex -> assertThat(((ApiLinkException) ex).errorCode())
                        .isEqualTo(ApiLinkException.ErrorCode.REDACTION_FAILED));
    }

    @Test
    void redactsTenKiBAdversarialInputUnder50MsWithRe2jLinearTimeGuarantee() {
        // Adversarial backtracking-hostile input (10 KiB)
        String adversarial = ("a".repeat(200) + "@b.c." + "9".repeat(50) + " Bearer " + "x".repeat(120) + " ")
                .repeat(28);
        assertThat(adversarial.length()).isGreaterThanOrEqualTo(10_240);

        ObjectNode doc = objectMapper.createObjectNode();
        doc.put("payload", adversarial);

        // Warm-up JIT
        redactor.redact(doc);

        long startNanos = System.nanoTime();
        redactor.redact(doc);
        long elapsedMs = (System.nanoTime() - startNanos) / 1_000_000L;

        assertThat(elapsedMs).isLessThan(50L);
    }

    @Test
    void pipelineHandles204NoContentAndEmpty200ResponsesCleanly() {
        OpenApiOperationSpec op = new OpenApiOperationSpec(
                "shop__ack",
                "shop",
                "Ack",
                "POST",
                "/ack",
                ActionType.WRITE,
                List.of(),
                null,
                false,
                Map.of("type", "object", "additionalProperties", false, "properties", Map.of())
        );

        OpenApiConnector mockConnector = mock(OpenApiConnector.class);
        when(mockConnector.activeToolNames()).thenReturn(java.util.Set.of("shop__ack"));
        when(mockConnector.findOperation("shop__ack")).thenReturn(java.util.Optional.of(op));
        when(mockConnector.execute(any(), any())).thenReturn(
                new ToolExecutionOutput(204, new byte[0], null, "req-204", OptionalLong.empty())
        );

        CredentialProvider mockCreds = mock(CredentialProvider.class);
        when(mockCreds.resolve(any())).thenReturn(
                new CredentialProvider.ResolvedCredential("Authorization", "Bearer tok", OptionalLong.empty())
        );

        ApiLinkProperties props = new ApiLinkProperties(1, null, null, ApiLinkProperties.DefaultsProperties.standard(), Map.of());
        ToolInvocationPipeline pipeline = new ToolInvocationPipeline(
                props,
                mockConnector,
                new Bucket4jRateLimiter(props),
                mockCreds,
                truncator,
                redactor,
                new AuditLogger(new SimpleMeterRegistry()),
                objectMapper
        );

        ExecutionContext ctx = new ExecutionContext("default", "MCP_CLIENT", "runtime-token", "c-1", "m-1", "r-1");
        InvocationResult result = pipeline.invoke(new ToolCall("shop__ack", "shop", Map.of(), ctx));

        assertThat(result).isInstanceOf(InvocationResult.Completed.class);
        InvocationResult.Completed completed = (InvocationResult.Completed) result;
        assertThat(completed.jsonBody()).isEqualTo("{\"status\":204,\"empty\":true}");
        assertThat(completed.truncated()).isFalse();
        assertThat(completed.redactionCount()).isZero();
    }

    @Test
    void bucket4jEnforcesAtomicMultiBandwidthWriteLimitsAndBoundedCaffeineCacheSize() {
        Bucket4jRateLimiter limiter = new Bucket4jRateLimiter(
                new ApiLinkProperties.RateLimitProperties(10, 2, 3),
                TimeMeter.SYSTEM_MILLISECONDS
        );
        OwnerServiceKey key = new OwnerServiceKey("default", "shop");

        // Minute limit = 2, hour limit = 3
        assertThat(limiter.tryConsume(key, ActionType.WRITE).allowed()).isTrue();
        assertThat(limiter.tryConsume(key, ActionType.WRITE).allowed()).isTrue();
        RateLimiter.RateLimitDecision third = limiter.tryConsume(key, ActionType.WRITE);
        assertThat(third.allowed()).isFalse();
        assertThat(third.retryAfterSeconds()).isGreaterThanOrEqualTo(1L);

        // Read bucket is completely independent
        assertThat(limiter.tryConsume(key, ActionType.READ).allowed()).isTrue();

        // Bounded Caffeine cache caps entries for many distinct OwnerServiceKeys
        Bucket4jRateLimiter bounded = new Bucket4jRateLimiter(
                new ApiLinkProperties.RateLimitProperties(10, 2, 3),
                TimeMeter.SYSTEM_MILLISECONDS,
                50L
        );
        for (int i = 0; i < 300; i++) {
            OwnerServiceKey tenantKey = new OwnerServiceKey("owner-" + i, "shop");
            assertThat(bounded.tryConsume(tenantKey, ActionType.READ).allowed()).isTrue();
            assertThat(bounded.tryConsume(tenantKey, ActionType.WRITE).allowed()).isTrue();
        }
        assertThat(bounded.estimatedReadBucketCount()).isLessThanOrEqualTo(50L);
        assertThat(bounded.estimatedWriteBucketCount()).isLessThanOrEqualTo(50L);
    }
}
