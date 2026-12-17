package org.arrowcast.apilink.gateway;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalLong;
import java.util.Set;

import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import org.arrowcast.apilink.config.ApiLinkProperties;
import org.arrowcast.apilink.connector.openapi.OpenApiConnector;
import org.arrowcast.apilink.connector.openapi.OpenApiOperationSpec;
import org.arrowcast.apilink.spi.ActionType;
import org.arrowcast.apilink.spi.ApiLinkException;
import org.arrowcast.apilink.spi.CredentialProvider;
import org.arrowcast.apilink.spi.ExecutionContext;
import org.arrowcast.apilink.spi.ToolCall;
import org.arrowcast.apilink.spi.ToolExecutionOutput;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.NullNode;
import tools.jackson.databind.node.ObjectNode;
import tools.jackson.databind.node.StringNode;

class ResponseProjectorTest {

    private final ObjectMapper objectMapper = new ObjectMapper();

    @Test
    void includeFieldsProjectsNestedArraysOverlappingPathsEmptyArraysTypeMismatchesAndPrimitives() {
        ResponseProjector projector = new ResponseProjector(Map.of(
                "shop__listOrders", new ApiLinkProperties.ResponseProjectionConfig(
                        List.of(
                                "items[].id",
                                "items[].status",
                                "customer",
                                "customer.id",
                                "emptyItems[].id",
                                "nextCursor",
                                "mismatchedObj.field",
                                "mismatchedArr[].field"
                        ),
                        List.of()
                ),
                "shop__listRootArray", new ApiLinkProperties.ResponseProjectionConfig(
                        List.of("[].id", "[].status"),
                        List.of()
                )
        ));

        JsonNode input = objectMapper.readTree("""
                {
                  "items": [
                    {"id": "ord-1", "status": "PAID", "hugeBlob": "drop-me"},
                    {"hugeBlobOnly": "drop-me"}
                  ],
                  "emptyItems": [],
                  "customer": {"id": "c-1", "name": "Alice", "tier": "GOLD"},
                  "nextCursor": "cur_2",
                  "mismatchedObj": "not-an-object",
                  "mismatchedArr": {"not": "an-array"},
                  "droppedTopLevel": 999
                }
                """);
        String originalBefore = objectMapper.writeValueAsString(input);

        ResponseProjector.ProjectionResult result = projector.project("shop__listOrders", input);
        assertThat(result.projected()).isTrue();
        // Must not mutate input tree
        assertThat(objectMapper.writeValueAsString(input)).isEqualTo(originalBefore);

        JsonNode out = result.node();
        assertThat(out.has("droppedTopLevel")).isFalse();
        assertThat(out.has("mismatchedObj")).isFalse();
        assertThat(out.has("mismatchedArr")).isFalse();
        assertThat(out.get("nextCursor").asString()).isEqualTo("cur_2");
        // Overlapping paths (customer + customer.id) collapse to broader ancestor (customer)
        assertThat(out.get("customer").get("id").asString()).isEqualTo("c-1");
        assertThat(out.get("customer").get("name").asString()).isEqualTo("Alice");
        assertThat(out.get("customer").get("tier").asString()).isEqualTo("GOLD");
        // Matched empty array preserved as []
        assertThat(out.get("emptyItems").isArray()).isTrue();
        assertThat(out.get("emptyItems")).isEmpty();
        // Array element cardinality preserved; missing selected fields emit {}
        assertThat(out.get("items")).hasSize(2);
        assertThat(out.get("items").get(0).get("id").asString()).isEqualTo("ord-1");
        assertThat(out.get("items").get(0).get("status").asString()).isEqualTo("PAID");
        assertThat(out.get("items").get(0).has("hugeBlob")).isFalse();
        assertThat(out.get("items").get(1).isObject()).isTrue();
        assertThat(out.get("items").get(1)).isEmpty();

        // Root array projection ([].id, [].status) and empty root array []
        JsonNode rootArr = objectMapper.readTree("[{\"id\":\"1\",\"status\":\"OK\",\"extra\":1},{\"extra\":2}]");
        JsonNode rootArrOut = projector.project("shop__listRootArray", rootArr).node();
        assertThat(rootArrOut).hasSize(2);
        assertThat(rootArrOut.get(0).get("id").asString()).isEqualTo("1");
        assertThat(rootArrOut.get(0).has("extra")).isFalse();
        assertThat(rootArrOut.get(1).isObject()).isTrue();
        assertThat(rootArrOut.get(1)).isEmpty();

        JsonNode emptyRootArr = projector.project("shop__listRootArray", objectMapper.createArrayNode()).node();
        assertThat(emptyRootArr.isArray()).isTrue();
        assertThat(emptyRootArr).isEmpty();

        // Root primitives: null passes through, non-null yields {}
        assertThat(projector.project("shop__listOrders", NullNode.getInstance()).node().isNull()).isTrue();
        JsonNode primitiveOut = projector.project("shop__listOrders", StringNode.valueOf("hello")).node();
        assertThat(primitiveOut.isObject()).isTrue();
        assertThat(primitiveOut).isEmpty();
    }

    @Test
    void excludeFieldsOmitsMatchedPathsPreservesEmptyArraysAndPassesThroughPrimitives() {
        ResponseProjector projector = new ResponseProjector(Map.of(
                "shop__getOrder", new ApiLinkProperties.ResponseProjectionConfig(
                        List.of(),
                        List.of("internalAuditLog", "metadata", "metadata.rawPayload", "items[].debug", "badBranch.child")
                ),
                "shop__listRoot", new ApiLinkProperties.ResponseProjectionConfig(
                        List.of(),
                        List.of("[].secretBlob")
                )
        ));

        JsonNode input = objectMapper.readTree("""
                {
                  "id": "ord-1",
                  "internalAuditLog": ["a", "b"],
                  "metadata": {"rawPayload": "huge", "trace": "t-1"},
                  "items": [{"sku": "S1", "debug": {"x": 1}}],
                  "emptyArr": [],
                  "badBranch": "scalar-preserved"
                }
                """);
        String originalBefore = objectMapper.writeValueAsString(input);

        JsonNode out = projector.project("shop__getOrder", input).node();
        assertThat(objectMapper.writeValueAsString(input)).isEqualTo(originalBefore);

        assertThat(out.get("id").asString()).isEqualTo("ord-1");
        assertThat(out.has("internalAuditLog")).isFalse();
        assertThat(out.has("metadata")).isFalse();
        assertThat(out.get("items").get(0).get("sku").asString()).isEqualTo("S1");
        assertThat(out.get("items").get(0).has("debug")).isFalse();
        assertThat(out.get("emptyArr").isArray()).isTrue();
        assertThat(out.get("emptyArr")).isEmpty();
        assertThat(out.get("badBranch").asString()).isEqualTo("scalar-preserved");

        // Root array and root primitive
        JsonNode rootOut = projector.project("shop__listRoot",
                objectMapper.readTree("[{\"id\":1,\"secretBlob\":\"drop\"}]")).node();
        assertThat(rootOut.get(0).get("id").intValue()).isEqualTo(1);
        assertThat(rootOut.get(0).has("secretBlob")).isFalse();
        assertThat(projector.project("shop__listRoot", objectMapper.createArrayNode()).node()).isEmpty();
        assertThat(projector.project("shop__getOrder", StringNode.valueOf("ok")).node().asString()).isEqualTo("ok");
    }

    @Test
    void failsClosedWithRedactionFailedWhenDepthExceeds64() {
        ResponseProjector projector = new ResponseProjector(Map.of(
                "shop__deep", new ApiLinkProperties.ResponseProjectionConfig(List.of("payload"), List.of()),
                "shop__deepExclude", new ApiLinkProperties.ResponseProjectionConfig(List.of(), List.of("other"))
        ));

        ObjectNode root = objectMapper.createObjectNode();
        ObjectNode cursor = root;
        for (int i = 0; i < 66; i++) {
            ObjectNode next = objectMapper.createObjectNode();
            cursor.set(i == 0 ? "payload" : "n", next);
            cursor = next;
        }
        cursor.put("leaf", "x");

        assertThatThrownBy(() -> projector.project("shop__deep", root))
                .isInstanceOf(ApiLinkException.class)
                .satisfies(ex -> assertThat(((ApiLinkException) ex).errorCode())
                        .isEqualTo(ApiLinkException.ErrorCode.REDACTION_FAILED));

        assertThatThrownBy(() -> projector.project("shop__deepExclude", root))
                .isInstanceOf(ApiLinkException.class)
                .satisfies(ex -> assertThat(((ApiLinkException) ex).errorCode())
                        .isEqualTo(ApiLinkException.ErrorCode.REDACTION_FAILED));
    }

    @Test
    void pipelineExecutesProjectorBeforeTruncatorAndStillRedactsSurvivingPii() {
        // 60 items * ~600 bytes = ~36 KB > 24576 byte budget, but after projecting out 'hugeBlob', fits in ~3 KB without truncation
        ObjectNode envelope = objectMapper.createObjectNode();
        ArrayNode items = objectMapper.createArrayNode();
        String hugeBlob = "x".repeat(550);
        for (int i = 0; i < 60; i++) {
            ObjectNode item = objectMapper.createObjectNode();
            item.put("id", "ord-" + i);
            item.put("customerEmail", "buyer" + i + "@example.com");
            item.put("hugeBlob", hugeBlob);
            items.add(item);
        }
        envelope.set("items", items);
        byte[] rawPayload = objectMapper.writeValueAsBytes(envelope);
        assertThat(rawPayload.length).isGreaterThan(32_768);

        OpenApiOperationSpec op = new OpenApiOperationSpec(
                "shop__listOrders", "shop", "List orders", "GET", "/orders",
                ActionType.READ, List.of(), null, false,
                Map.of("type", "object", "additionalProperties", false, "properties", Map.of())
        );

        OpenApiConnector mockConnector = mock(OpenApiConnector.class);
        when(mockConnector.activeToolNames()).thenReturn(Set.of("shop__listOrders"));
        when(mockConnector.findOperation("shop__listOrders")).thenReturn(Optional.of(op));
        when(mockConnector.execute(any(), any())).thenReturn(
                new ToolExecutionOutput(200, rawPayload, "application/json", "req-proj", OptionalLong.empty()));

        CredentialProvider mockCreds = mock(CredentialProvider.class);
        when(mockCreds.resolve(any())).thenReturn(
                new CredentialProvider.ResolvedCredential("Authorization", "Bearer tok", OptionalLong.empty()));

        ApiLinkProperties.ServiceConfig shop = new ApiLinkProperties.ServiceConfig(
                "classpath:specs/local-mock-commerce-oas30.yaml",
                "e1aaf788e85cc2f8d6ff5dc9e4441338c07ff3b7c5ab96a097e40bf397b723f8",
                "https://api.shop.example.com",
                List.of("api.shop.example.com"),
                3000, 15000,
                new ApiLinkProperties.AuthConfig(
                        "static-header", null, null, null, null, null, null, null, null, null, null, null,
                        "Authorization", "Bearer ", "tok"),
                new ApiLinkProperties.ExposeConfig(
                        List.of("listOrders"),
                        List.of(),
                        List.of(),
                        List.of(),
                        Map.of("shop__listOrders", new ApiLinkProperties.ResponseProjectionConfig(
                                List.of("items[].id", "items[].customerEmail"),
                                List.of()
                        ))
                )
        );
        ApiLinkProperties props = new ApiLinkProperties(
                1, null, null, ApiLinkProperties.DefaultsProperties.standard(), Map.of("shop", shop));

        Logger auditLog = (Logger) LoggerFactory.getLogger(AuditLogger.class);
        ListAppender<ILoggingEvent> appender = new ListAppender<>();
        appender.start();
        auditLog.addAppender(appender);

        try {
            ToolInvocationPipeline pipeline = new ToolInvocationPipeline(
                    props,
                    mockConnector,
                    new Bucket4jRateLimiter(props),
                    mockCreds,
                    new ResponseProjector(props),
                    new JsonTruncator(objectMapper),
                    new PiiRedactor(props),
                    new AuditLogger(new SimpleMeterRegistry()),
                    objectMapper
            );

            ExecutionContext ctx = new ExecutionContext("default", "MCP_CLIENT", "runtime-token", "c-1", "m-1", "r-1");
            InvocationResult res = pipeline.invoke(new ToolCall("shop__listOrders", "shop", Map.of(), ctx));

            assertThat(res).isInstanceOf(InvocationResult.Completed.class);
            InvocationResult.Completed completed = (InvocationResult.Completed) res;
            // All 60 items survived WITHOUT truncation because hugeBlob was projected out first
            assertThat(completed.truncated()).isFalse();
            assertThat(completed.redactionCount()).isEqualTo(60);
            assertThat(completed.jsonBody())
                    .doesNotContain("hugeBlob")
                    .doesNotContain("@example.com")
                    .contains("\"[REDACTED]\"");

            JsonNode out = objectMapper.readTree(completed.jsonBody());
            assertThat(out.get("items")).hasSize(60);
            assertThat(out.get("items").get(59).get("id").asString()).isEqualTo("ord-59");
            assertThat(out.get("items").get(59).get("customerEmail").asString()).isEqualTo("[REDACTED]");

            assertThat(appender.list).anySatisfy(event -> assertThat(event.getKeyValuePairs())
                    .anyMatch(kv -> "event_type".equals(kv.key) && AuditLogger.EVENT_TOOL_RESULT.equals(kv.value))
                    .anyMatch(kv -> "response_projected".equals(kv.key) && Boolean.TRUE.equals(kv.value)));
        } finally {
            auditLog.detachAppender(appender);
        }
    }
}
