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

        // True PII fields using camelCase, snake_case, plurals, digit suffixes, and exact names that MUST be redacted
        root.put("access_token", "ya29.secret");
        root.put("accessTokens", "tok-list");
        root.put("refreshTokens", "ref-list");
        root.put("emails", "a@example.com");
        root.put("phones", "555-000-1111");
        root.put("passwords", "pw-1");
        root.put("secrets", "sec-1");
        root.put("clientSecrets", "cli-sec");
        root.put("user_secrets", "usr-sec");
        root.put("ssns", "000-11-2222");
        root.put("authorizations", "auth-blob");
        root.put("phone1", "555-222-3333");
        root.put("email1", "first@example.com");
        root.put("password1", "pw1");
        root.put("oauth2token", "oa2-tok");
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
        assertThat(out.get("accessTokens").asString()).isEqualTo("[REDACTED]");
        assertThat(out.get("refreshTokens").asString()).isEqualTo("[REDACTED]");
        assertThat(out.get("emails").asString()).isEqualTo("[REDACTED]");
        assertThat(out.get("phones").asString()).isEqualTo("[REDACTED]");
        assertThat(out.get("passwords").asString()).isEqualTo("[REDACTED]");
        assertThat(out.get("secrets").asString()).isEqualTo("[REDACTED]");
        assertThat(out.get("clientSecrets").asString()).isEqualTo("[REDACTED]");
        assertThat(out.get("user_secrets").asString()).isEqualTo("[REDACTED]");
        assertThat(out.get("ssns").asString()).isEqualTo("[REDACTED]");
        assertThat(out.get("authorizations").asString()).isEqualTo("[REDACTED]");
        assertThat(out.get("phone1").asString()).isEqualTo("[REDACTED]");
        assertThat(out.get("email1").asString()).isEqualTo("[REDACTED]");
        assertThat(out.get("password1").asString()).isEqualTo("[REDACTED]");
        assertThat(out.get("oauth2token").asString()).isEqualTo("[REDACTED]");
        assertThat(out.get("userEmail").asString()).isEqualTo("[REDACTED]");
        assertThat(out.get("customer_phone").asString()).isEqualTo("[REDACTED]");
        assertThat(out.get("passwordHash").asString()).isEqualTo("[REDACTED]");
        assertThat(out.get("clientSecret").asString()).isEqualTo("[REDACTED]");
        assertThat(out.get("ssn").asString()).isEqualTo("[REDACTED]");
        assertThat(out.get("authorization").asString()).isEqualTo("[REDACTED]");
    }

    @Test
    void redactsE164PhoneNumbersWithoutFalsePositivesOnTimezoneOffsetsOrOverlongDigits() {
        ObjectNode root = objectMapper.createObjectNode();
        root.put("contactUs", "Call +14155552671 or UK +447911123456 or tel:+33123456789");
        root.put("timestamp", "2026-12-15T12:00:00+0530");
        root.put("longId", "+12345678901234567890");

        JsonNode out = redactor.redact(root).node();

        assertThat(out.get("contactUs").asString())
                .isEqualTo("Call [REDACTED] or UK [REDACTED] or tel:[REDACTED]")
                .doesNotContain("+14155552671")
                .doesNotContain("+447911123456")
                .doesNotContain("+33123456789");
        assertThat(out.get("timestamp").asString()).isEqualTo("2026-12-15T12:00:00+0530");
        assertThat(out.get("longId").asString()).isEqualTo("+12345678901234567890");
    }

    @Test
    void redactsTruncatedTopLevelSensitiveArrayInsteadOfBypassingFieldNameRedaction() {
        ObjectNode envelope = objectMapper.createObjectNode();
        ArrayNode secrets = objectMapper.createArrayNode();
        for (int i = 0; i < 600; i++) {
            secrets.add("opaque-secret-value-" + i + "-" + "x".repeat(40));
        }
        envelope.set("secrets", secrets);
        envelope.put("nextCursor", "cur_page_2");

        // 1. Direct truncator + redactor check
        int maxReturnBytes = 16_384;
        JsonTruncator.TruncationOutcome outcome = truncator.truncate(envelope, maxReturnBytes);
        assertThat(outcome.truncated()).isTrue();
        assertThat(outcome.sourceField()).isEqualTo("secrets");

        PiiRedactor.RedactionResult redacted = redactor.redact(outcome.node(), outcome.sourceField());
        JsonNode redactedNode = redacted.node();
        assertThat(redactedNode.get("data").asString()).isEqualTo("[REDACTED]");
        assertThat(redactedNode.get("sourceField").asString()).isEqualTo("secrets");
        assertThat(redactedNode.get("preservedFields").get("nextCursor").asString()).isEqualTo("cur_page_2");
        assertThat(redacted.redactionCount()).isEqualTo(1);

        // 2. End-to-end through ToolInvocationPipeline
        byte[] payloadBytes = objectMapper.writeValueAsBytes(envelope);
        ToolInvocationPipeline pipeline = pipelineReturning(200, payloadBytes);
        ExecutionContext ctx = new ExecutionContext("default", "MCP_CLIENT", "runtime-token", "c-1", "m-1", "r-1");
        InvocationResult result = pipeline.invoke(new ToolCall("shop__ack", "shop", Map.of(), ctx));

        assertThat(result).isInstanceOf(InvocationResult.Completed.class);
        InvocationResult.Completed completed = (InvocationResult.Completed) result;
        assertThat(completed.truncated()).isTrue();
        assertThat(completed.redactionCount()).isEqualTo(1);
        assertThat(completed.jsonBody())
                .doesNotContain("opaque-secret-value-")
                .contains("\"data\":\"[REDACTED]\"")
                .contains("\"nextCursor\":\"cur_page_2\"");
    }

    @Test
    void sanitizesNon2xxJsonHtmlBisectedAndOversizedErrorBodiesWithoutLeakingSecrets() {
        ExecutionContext ctx = new ExecutionContext("default", "MCP_CLIENT", "runtime-token", "c-1", "m-1", "r-1");

        // 1. JSON 400 echoing sensitive password/api_secret fields
        byte[] jsonErr = "{\"error\":\"invalid_credentials\",\"password\":\"superSecret123\",\"api_secret\":\"sk_live_999\"}"
                .getBytes(StandardCharsets.UTF_8);
        InvocationResult jsonRes = pipelineReturning(400, jsonErr)
                .invoke(new ToolCall("shop__ack", "shop", Map.of(), ctx));
        assertThat(jsonRes).isInstanceOf(InvocationResult.Denied.class);
        String jsonMsg = ((InvocationResult.Denied) jsonRes).message();
        assertThat(jsonMsg)
                .startsWith("Upstream returned HTTP 400:")
                .contains("[REDACTED]")
                .doesNotContain("superSecret123")
                .doesNotContain("sk_live_999");

        // 2. HTML error page with >1200 bytes of tags before an email (previously bisected at 1024 bytes)
        String htmlPage = "<html><head><meta name=\"pad\" content=\"" + "a".repeat(1200)
                + "\"></head><body>Failure for alice.smith@example.com</body></html>";
        InvocationResult htmlRes = pipelineReturning(500, htmlPage.getBytes(StandardCharsets.UTF_8))
                .invoke(new ToolCall("shop__ack", "shop", Map.of(), ctx));
        String htmlMsg = ((InvocationResult.Denied) htmlRes).message();
        assertThat(htmlMsg)
                .contains("Failure for [REDACTED]")
                .doesNotContain("alice.smith")
                .doesNotContain("example.com");

        // 3. Large text body with an email straddling the 16 KiB sample boundary -> bisected fragment dropped
        String largeText = "<html><head><meta name=\"p\" content=\"" + "x".repeat(16_340)
                + "\"></head><body>user " + "secret.user@corp.example.com" + " failed</body></html>";
        InvocationResult largeRes = pipelineReturning(502, largeText.getBytes(StandardCharsets.UTF_8))
                .invoke(new ToolCall("shop__ack", "shop", Map.of(), ctx));
        String largeMsg = ((InvocationResult.Denied) largeRes).message();
        assertThat(largeMsg)
                .doesNotContain("secret.user")
                .doesNotContain("corp.example");

        // 4. Oversized (>64 KiB) JSON error fails closed to status-only prefix
        String hugeJson = "{\"password\":\"leak-me\",\"blob\":\"" + "z".repeat(70_000) + "\"}";
        InvocationResult hugeJsonRes = pipelineReturning(500, hugeJson.getBytes(StandardCharsets.UTF_8))
                .invoke(new ToolCall("shop__ack", "shop", Map.of(), ctx));
        assertThat(((InvocationResult.Denied) hugeJsonRes).message()).isEqualTo("Upstream returned HTTP 500");

        // 5. Surrogate pair (emoji) at the 256-char summary boundary does not produce unpaired high surrogate
        String emojiMsg = "E".repeat(226) + "\uD83D\uDE80" + "tail-overflow";
        InvocationResult emojiRes = pipelineReturning(400, emojiMsg.getBytes(StandardCharsets.UTF_8))
                .invoke(new ToolCall("shop__ack", "shop", Map.of(), ctx));
        String truncatedEmoji = ((InvocationResult.Denied) emojiRes).message();
        assertThat(truncatedEmoji.length()).isLessThanOrEqualTo(256);
        for (int i = 0; i < truncatedEmoji.length(); i++) {
            char c = truncatedEmoji.charAt(i);
            if (Character.isHighSurrogate(c)) {
                assertThat(i + 1).isLessThan(truncatedEmoji.length());
                assertThat(Character.isLowSurrogate(truncatedEmoji.charAt(i + 1))).isTrue();
            }
        }
    }

    private ToolInvocationPipeline pipelineReturning(int statusCode, byte[] rawBody) {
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
                new ToolExecutionOutput(statusCode, rawBody, "application/json", "req-test", OptionalLong.empty())
        );

        CredentialProvider mockCreds = mock(CredentialProvider.class);
        when(mockCreds.resolve(any())).thenReturn(
                new CredentialProvider.ResolvedCredential("Authorization", "Bearer tok", OptionalLong.empty())
        );

        ApiLinkProperties props = new ApiLinkProperties(
                1, null, null, ApiLinkProperties.DefaultsProperties.standard(), Map.of());
        return new ToolInvocationPipeline(
                props,
                mockConnector,
                new Bucket4jRateLimiter(props),
                mockCreds,
                truncator,
                redactor,
                new AuditLogger(new SimpleMeterRegistry()),
                objectMapper
        );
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

    @Test
    void disambiguatesCollidingRedactedObjectKeysInsteadOfSilentlyOverwritingValues() {
        ObjectNode root = objectMapper.createObjectNode();
        root.put("alice@example.com", "val-alice");
        root.put("bob@example.com", "val-bob");
        root.put("[REDACTED]", "val-literal");

        JsonNode out = redactor.redact(root).node();

        assertThat(out.size()).isEqualTo(3);
        assertThat(out.get("[REDACTED]").asString()).isEqualTo("val-alice");
        assertThat(out.get("[REDACTED]_2").asString()).isEqualTo("val-bob");
        assertThat(out.get("[REDACTED]_3").asString()).isEqualTo("val-literal");
    }

    @Test
    void pipelineReportsTruncatedTrueWhenPostRedactionExpansionTriggersEnforceFinalBudget() {
        // Build an array under the 90% pre-redaction threshold (24576 * 0.90 = 22118) whose redaction
        // expands short "email":"a" values to "[REDACTED]" (+9 bytes each), pushing it over 24576 bytes!
        ObjectNode envelope = objectMapper.createObjectNode();
        ArrayNode items = objectMapper.createArrayNode();
        for (int i = 0; i < 820; i++) {
            ObjectNode row = objectMapper.createObjectNode();
            row.put("i", i);
            row.put("email", "a");
            items.add(row);
        }
        envelope.set("items", items);
        byte[] rawBytes = objectMapper.writeValueAsBytes(envelope);
        // Verify precondition: fits in pre-redaction 90% budget (<= 22118), expands past 24576 after redaction
        assertThat(rawBytes.length).isLessThanOrEqualTo(22_118);

        ToolInvocationPipeline pipeline = pipelineReturning(200, rawBytes);
        ExecutionContext ctx = new ExecutionContext("default", "MCP_CLIENT", "runtime-token", "c-1", "m-1", "r-1");
        InvocationResult result = pipeline.invoke(new ToolCall("shop__ack", "shop", Map.of(), ctx));

        assertThat(result).isInstanceOf(InvocationResult.Completed.class);
        InvocationResult.Completed completed = (InvocationResult.Completed) result;
        assertThat(completed.truncated()).isTrue();
        assertThat(completed.jsonBody().getBytes(StandardCharsets.UTF_8).length).isLessThanOrEqualTo(24_576);
        assertThat(completed.jsonBody()).contains("\"truncated\":true").contains("\"sourceField\":\"items\"");
    }

    @Test
    void preservesBoundedScalarSiblingsInLinearTimeAcrossThousandsOfFields() {
        ObjectNode envelope = objectMapper.createObjectNode();
        ArrayNode items = objectMapper.createArrayNode();
        for (int i = 0; i < 60; i++) {
            items.add("x".repeat(400));
        }
        envelope.set("items", items);
        for (int i = 0; i < 3_000; i++) {
            envelope.put("k" + i, "val-" + i);
        }

        long startNanos = System.nanoTime();
        JsonTruncator.TruncationOutcome outcome = truncator.truncate(envelope, 16_384);
        long elapsedMs = (System.nanoTime() - startNanos) / 1_000_000L;

        assertThat(outcome.truncated()).isTrue();
        JsonNode preserved = outcome.node().get("preservedFields");
        assertThat(preserved).isNotNull();
        assertThat(objectMapper.writeValueAsBytes(preserved).length)
                .isLessThanOrEqualTo(JsonTruncator.MAX_PRESERVED_FIELDS_BYTES);
        assertThat(elapsedMs).isLessThan(200L);
    }

    @Test
    void spiRecordsWithByteArraysImplementValueEqualityAndCleanToString() {
        org.arrowcast.apilink.spi.TokenCipher.EncryptedPayload p1 =
                new org.arrowcast.apilink.spi.TokenCipher.EncryptedPayload("v1", new byte[] { 1, 2, 3 }, new byte[] { 4, 5 });
        org.arrowcast.apilink.spi.TokenCipher.EncryptedPayload p2 =
                new org.arrowcast.apilink.spi.TokenCipher.EncryptedPayload("v1", new byte[] { 1, 2, 3 }, new byte[] { 4, 5 });
        assertThat(p1).isEqualTo(p2).hasSameHashCodeAs(p2);

        ToolExecutionOutput o1 = new ToolExecutionOutput(200, "hello".getBytes(StandardCharsets.UTF_8), "application/json", "r1", OptionalLong.empty());
        ToolExecutionOutput o2 = new ToolExecutionOutput(200, "hello".getBytes(StandardCharsets.UTF_8), "application/json", "r1", OptionalLong.empty());
        assertThat(o1).isEqualTo(o2).hasSameHashCodeAs(o2);
        assertThat(o1.toString()).contains("rawBodyBytes=5B").doesNotContain("[B@");

        // ToolCall.toString() must never print raw argument values
        ExecutionContext ctx = new ExecutionContext("default", "MCP_CLIENT", "runtime-token", "c-1", "m-1", "r-1");
        ToolCall sensitiveCall = new ToolCall("shop__pay", "shop", Map.of("body", Map.of("password", "topSecret999")), ctx);
        assertThat(sensitiveCall.toString())
                .contains("argumentKeys=[body]")
                .doesNotContain("topSecret999");

        // Bucket4jRateLimiter wires custom TimeMeter into Caffeine eviction ticker
        java.util.concurrent.atomic.AtomicLong fakeTimeNanos = new java.util.concurrent.atomic.AtomicLong(1_000_000_000L);
        TimeMeter fakeMeter = new TimeMeter() {
            @Override
            public long currentTimeNanos() {
                return fakeTimeNanos.get();
            }

            @Override
            public boolean isWallClockBased() {
                return false;
            }
        };
        Bucket4jRateLimiter timedLimiter = new Bucket4jRateLimiter(
                new ApiLinkProperties.RateLimitProperties(10, 2, 3), fakeMeter);
        assertThat(timedLimiter.tryConsume(new OwnerServiceKey("owner-ttl", "shop"), ActionType.READ).allowed()).isTrue();
        assertThat(timedLimiter.estimatedReadBucketCount()).isEqualTo(1L);
        // Advance custom TimeMeter beyond 2-hour expireAfterAccess window
        fakeTimeNanos.addAndGet(Bucket4jRateLimiter.BUCKET_EXPIRE_AFTER_ACCESS.plusMinutes(5).toNanos());
        assertThat(timedLimiter.estimatedReadBucketCount()).isZero();
    }
}
