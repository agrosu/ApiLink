package org.arrowcast.apilink.connector.openapi;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import org.arrowcast.apilink.config.ApiLinkProperties;
import org.arrowcast.apilink.spi.ActionType;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;
import org.springframework.core.io.DefaultResourceLoader;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class OpenApiCatalogLoaderTest {

    private static final String FIXTURE_PATH = "classpath:specs/complex-oas31-fixture.yaml";
    private static String fixtureSha256;
    private static long fixtureSizeBytes;

    @BeforeAll
    static void computeFixtureMetadata() throws Exception {
        Path path = Path.of("src/test/resources/specs/complex-oas31-fixture.yaml");
        byte[] bytes = Files.readAllBytes(path);
        fixtureSizeBytes = bytes.length;
        fixtureSha256 = OpenApiCatalogLoader.sha256Hex(bytes);
    }

    @Test
    @SuppressWarnings("unchecked")
    void loadsComplexMultiMegabyteOas31SpecAndCompactsSchemas() {
        assertThat(fixtureSizeBytes).isGreaterThanOrEqualTo(2L * 1024 * 1024);

        Logger loaderLogger = (Logger) LoggerFactory.getLogger(OpenApiCatalogLoader.class);
        ListAppender<ILoggingEvent> appender = new ListAppender<>();
        appender.start();
        loaderLogger.addAppender(appender);

        try {
            ApiLinkProperties props = propertiesForCatalog(
                    fixtureSha256,
                    25,
                    List.of("getCategory", "GET /catalog/items", "searchCatalog", "submitForm"),
                    List.of("searchCatalog"),
                    List.of("catalog__submitForm")
            );
            OpenApiCatalogLoader loader = new OpenApiCatalogLoader(props, new DefaultResourceLoader());

            Map<String, OpenApiOperationSpec> catalog = loader.loadAll();

            assertThat(catalog.keySet()).containsExactlyInAnyOrder(
                    "catalog__getCategory",
                    "catalog__get_catalog_items",
                    "catalog__searchCatalog",
                    "catalog__submitForm"
            );

            // 1. Path-level parameter inheritance + operation-level override + description truncation
            OpenApiOperationSpec getCategory = catalog.get("catalog__getCategory");
            assertThat(getCategory.actionType()).isEqualTo(ActionType.READ);
            assertThat(getCategory.description()).hasSize(200).endsWith("...");
            Map<String, Object> getCategoryProps = (Map<String, Object>) getCategory.inputJsonSchema().get("properties");
            assertThat(getCategoryProps).containsKeys("path", "query", "headers");
            assertThat((List<String>) getCategory.inputJsonSchema().get("required"))
                    .containsExactlyInAnyOrder("path", "query");

            Map<String, Object> querySection = (Map<String, Object>) getCategoryProps.get("query");
            assertThat((List<String>) querySection.get("required")).containsExactly("includeArchived");
            Map<String, Object> includeArchivedSchema =
                    (Map<String, Object>) ((Map<String, Object>) querySection.get("properties")).get("includeArchived");
            assertThat(includeArchivedSchema)
                    .containsEntry("type", "boolean")
                    .containsEntry("description", "Operation-level override flag")
                    .doesNotContainKey("examples");

            // 2. Fallback naming when operationId is omitted + inherited path-level parameter
            OpenApiOperationSpec listItems = catalog.get("catalog__get_catalog_items");
            assertThat(listItems.actionType()).isEqualTo(ActionType.READ);
            Map<String, Object> listItemsProps = (Map<String, Object>) listItems.inputJsonSchema().get("properties");
            Map<String, Object> localeSchema = (Map<String, Object>) ((Map<String, Object>)
                    ((Map<String, Object>) listItemsProps.get("query")).get("properties")).get("locale");
            assertThat(localeSchema)
                    .containsEntry("type", "string")
                    .containsEntry("default", "en-US");

            // 3. POST-as-READ override + allOf merge + circular $ref compaction + OAS 3.1 type array + nullable anyOf
            OpenApiOperationSpec searchCatalog = catalog.get("catalog__searchCatalog");
            assertThat(searchCatalog.actionType()).isEqualTo(ActionType.READ);
            assertThat(searchCatalog.requestBodyContentType()).isEqualTo("application/json");
            assertThat(searchCatalog.requestBodyRequired()).isTrue();

            Map<String, Object> searchBody =
                    (Map<String, Object>) ((Map<String, Object>) searchCatalog.inputJsonSchema().get("properties")).get("body");
            assertThat(searchBody)
                    .containsEntry("type", "object")
                    .doesNotContainKey("examples")
                    .doesNotContainKey("externalDocs");
            assertThat((String) searchBody.get("description")).hasSize(200).endsWith("...");
            assertThat((List<String>) searchBody.get("required"))
                    .containsExactlyInAnyOrder("correlationTag", "slug");

            Map<String, Object> bodyProps = (Map<String, Object>) searchBody.get("properties");
            assertThat(bodyProps).containsKeys("correlationTag", "slug", "nickname", "pageSize", "parent");
            assertThat((Map<String, Object>) bodyProps.get("nickname")).containsEntry("type", "string");
            assertThat((Map<String, Object>) bodyProps.get("pageSize"))
                    .containsEntry("type", "integer")
                    .containsEntry("minimum", 1L)
                    .containsEntry("maximum", 100L);
            assertThat((Map<String, Object>) bodyProps.get("parent"))
                    .containsExactly(Map.entry("type", "object"));

            // 4. application/x-www-form-urlencoded WRITE tool
            OpenApiOperationSpec submitForm = catalog.get("catalog__submitForm");
            assertThat(submitForm.actionType()).isEqualTo(ActionType.WRITE);
            assertThat(submitForm.requestBodyContentType()).isEqualTo("application/x-www-form-urlencoded");
            assertThat(submitForm.requestBodyRequired()).isTrue();
            assertThat((List<String>) submitForm.inputJsonSchema().get("required")).containsExactly("body");

            // 5. Verify WARN emitted for POST-as-READ override and enabled WRITE tools
            assertThat(appender.list)
                    .anyMatch(e -> e.getLevel() == Level.WARN
                            && e.getFormattedMessage().contains("POST operations explicitly overridden to READ"));
            assertThat(appender.list)
                    .anyMatch(e -> e.getLevel() == Level.WARN
                            && e.getFormattedMessage().contains("WRITE tools explicitly enabled"));
        } finally {
            loaderLogger.detachAppender(appender);
        }
    }

    @Test
    void rejectsSha256MismatchAtBoot() {
        ApiLinkProperties props = propertiesForCatalog(
                "0".repeat(64),
                25,
                List.of("getCategory"),
                List.of(),
                List.of()
        );
        OpenApiCatalogLoader loader = new OpenApiCatalogLoader(props, new DefaultResourceLoader());

        assertThatThrownBy(loader::loadAll)
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("SHA-256 mismatch");
    }

    @Test
    void rejectsNonLocalExternalRefAtBoot() {
        ApiLinkProperties props = propertiesForCatalog(
                fixtureSha256,
                25,
                List.of("badExternalRef"),
                List.of(),
                List.of()
        );
        OpenApiCatalogLoader loader = new OpenApiCatalogLoader(props, new DefaultResourceLoader());

        assertThatThrownBy(loader::loadAll)
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("Non-local OpenAPI $ref is forbidden");
    }

    @Test
    void rejectsDeleteInEnabledWriteToolsAtBoot() {
        ApiLinkProperties props = propertiesForCatalog(
                fixtureSha256,
                25,
                List.of("getCategory", "deleteItem"),
                List.of(),
                List.of("catalog__deleteItem")
        );
        OpenApiCatalogLoader loader = new OpenApiCatalogLoader(props, new DefaultResourceLoader());

        assertThatThrownBy(loader::loadAll)
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("DELETE operation")
                .hasMessageContaining("hard-banned");
    }

    @Test
    void rejectsDeleteInReadOverridesAtBoot() {
        ApiLinkProperties props = propertiesForCatalog(
                fixtureSha256,
                25,
                List.of("getCategory", "deleteItem"),
                List.of("deleteItem"),
                List.of()
        );
        OpenApiCatalogLoader loader = new OpenApiCatalogLoader(props, new DefaultResourceLoader());

        assertThatThrownBy(loader::loadAll)
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("DELETE operation")
                .hasMessageContaining("hard-banned");
    }

    @Test
    void rejectsDanglingSelectorsInOperationIdsAndOverridesAtBoot() {
        ApiLinkProperties danglingOp = propertiesForCatalog(
                fixtureSha256,
                25,
                List.of("getCategory", "nonExistentOperation"),
                List.of(),
                List.of()
        );
        assertThatThrownBy(() -> new OpenApiCatalogLoader(danglingOp, new DefaultResourceLoader()).loadAll())
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("expose.operation-ids")
                .hasMessageContaining("nonExistentOperation");

        ApiLinkProperties danglingWrite = propertiesForCatalog(
                fixtureSha256,
                25,
                List.of("getCategory"),
                List.of(),
                List.of("catalog__missingWriteTool")
        );
        assertThatThrownBy(() -> new OpenApiCatalogLoader(danglingWrite, new DefaultResourceLoader()).loadAll())
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("expose.enabled-write-tools")
                .hasMessageContaining("catalog__missingWriteTool");

        ApiLinkProperties danglingReadOverride = propertiesForCatalog(
                fixtureSha256,
                25,
                List.of("getCategory"),
                List.of("missingReadOverride"),
                List.of()
        );
        assertThatThrownBy(() -> new OpenApiCatalogLoader(danglingReadOverride, new DefaultResourceLoader()).loadAll())
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("expose.read-overrides")
                .hasMessageContaining("missingReadOverride");
    }

    @Test
    void rejectsUnsupportedMultipartFormDataAtBoot() {
        ApiLinkProperties props = propertiesForCatalog(
                fixtureSha256,
                25,
                List.of("uploadFile"),
                List.of(),
                List.of("catalog__uploadFile")
        );
        OpenApiCatalogLoader loader = new OpenApiCatalogLoader(props, new DefaultResourceLoader());

        assertThatThrownBy(loader::loadAll)
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("unsupported requestBody media types");
    }

    @Test
    void rejectsWhenActiveToolCountExceedsMaxToolsPerService() {
        ApiLinkProperties props = propertiesForCatalog(
                fixtureSha256,
                1,
                List.of("getCategory", "GET /catalog/items"),
                List.of(),
                List.of()
        );
        OpenApiCatalogLoader loader = new OpenApiCatalogLoader(props, new DefaultResourceLoader());

        assertThatThrownBy(loader::loadAll)
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("exceeding max-tools-per-service");
    }

    @Test
    void excludesUnoptedWriteOperationsFromActiveCatalog() {
        ApiLinkProperties props = propertiesForCatalog(
                fixtureSha256,
                25,
                List.of("getCategory", "submitForm"),
                List.of(),
                List.of()
        );
        OpenApiCatalogLoader loader = new OpenApiCatalogLoader(props, new DefaultResourceLoader());

        Map<String, OpenApiOperationSpec> catalog = loader.loadAll();
        assertThat(catalog.keySet()).containsExactly("catalog__getCategory");
    }

    @Test
    @SuppressWarnings("unchecked")
    void preservesMultiBranchOneOfAndAnyOfUnionsAndValidatesThroughPipeline() throws Exception {
        String unionYaml = """
                openapi: "3.1.0"
                info:
                  title: Payments Union Spec
                  version: "1.0.0"
                paths:
                  /payments:
                    post:
                      operationId: createPayment
                      summary: Create payment with union payment method
                      requestBody:
                        required: true
                        content:
                          application/json:
                            schema:
                              type: object
                              required: [method, metadata]
                              properties:
                                method:
                                  oneOf:
                                    - $ref: "#/components/schemas/CardPayment"
                                    - $ref: "#/components/schemas/BankPayment"
                                  discriminator:
                                    propertyName: type
                                metadata:
                                  anyOf:
                                    - type: string
                                    - type: integer
                                oversizedUnion:
                                  oneOf:
                                    - type: object
                                      properties: { a: { type: string } }
                                    - type: object
                                      properties: { b: { type: string } }
                                    - type: object
                                      properties: { c: { type: string } }
                                    - type: object
                                      properties: { d: { type: string } }
                                    - type: object
                                      properties: { e: { type: string } }
                                    - type: object
                                      properties: { f: { type: string } }
                                    - type: object
                                      properties: { g: { type: string } }
                                    - type: object
                                      properties: { h: { type: string } }
                                    - type: object
                                      properties: { i: { type: string } }
                      responses:
                        "200":
                          description: OK
                components:
                  schemas:
                    CardPayment:
                      type: object
                      additionalProperties: false
                      required: [type, last4]
                      properties:
                        type:
                          type: string
                          enum: ["card"]
                        last4:
                          type: string
                    BankPayment:
                      type: object
                      additionalProperties: false
                      required: [type, routingNumber]
                      properties:
                        type:
                          type: string
                          enum: ["bank"]
                        routingNumber:
                          type: string
                """;
        Path tempSpec = Files.createTempFile("apilink-union-spec-", ".yaml");
        try {
            byte[] bytes = unionYaml.getBytes(java.nio.charset.StandardCharsets.UTF_8);
            Files.write(tempSpec, bytes);
            String sha = OpenApiCatalogLoader.sha256Hex(bytes);

            Logger compactorLogger = (Logger) LoggerFactory.getLogger(SelectiveSchemaCompactor.class);
            ListAppender<ILoggingEvent> appender = new ListAppender<>();
            appender.start();
            compactorLogger.addAppender(appender);
            try {
                ApiLinkProperties props = propertiesForSpec(
                        tempSpec.toUri().toString(),
                        sha,
                        List.of("createPayment"),
                        List.of(),
                        List.of("payments__createPayment")
                );
                OpenApiCatalogLoader loader = new OpenApiCatalogLoader(props, new DefaultResourceLoader());
                Map<String, OpenApiOperationSpec> catalog = loader.loadAll();

                OpenApiOperationSpec op = catalog.get("payments__createPayment");
                assertThat(op).isNotNull();

                Map<String, Object> body = (Map<String, Object>)
                        ((Map<String, Object>) op.inputJsonSchema().get("properties")).get("body");
                Map<String, Object> bodyProps = (Map<String, Object>) body.get("properties");

                // 1. Two-branch oneOf preserved with discriminator.propertyName
                Map<String, Object> methodSchema = (Map<String, Object>) bodyProps.get("method");
                assertThat(methodSchema).containsKey("oneOf").containsKey("discriminator");
                assertThat((List<Map<String, Object>>) methodSchema.get("oneOf")).hasSize(2);
                assertThat((Map<String, Object>) methodSchema.get("discriminator"))
                        .containsEntry("propertyName", "type");

                // 2. Two-branch anyOf preserved
                Map<String, Object> metadataSchema = (Map<String, Object>) bodyProps.get("metadata");
                assertThat(metadataSchema).containsKey("anyOf");
                assertThat((List<Map<String, Object>>) metadataSchema.get("anyOf")).hasSize(2);

                // 3. >8 branches falls back to {"type": "object"} with structured WARN containing tool_name and field_path
                Map<String, Object> oversizedSchema = (Map<String, Object>) bodyProps.get("oversizedUnion");
                assertThat(oversizedSchema).containsExactly(Map.entry("type", "object"));
                assertThat(appender.list).anySatisfy(event -> {
                    assertThat(event.getLevel()).isEqualTo(Level.WARN);
                    assertThat(event.getKeyValuePairs())
                            .anyMatch(kv -> "tool_name".equals(kv.key)
                                    && "payments__createPayment".equals(kv.value))
                            .anyMatch(kv -> "field_path".equals(kv.key)
                                    && String.valueOf(kv.value).contains("oversizedUnion"));
                });

                // 4. End-to-end ToolInvocationPipeline schema validation accepts valid Card/Bank and rejects invalid union
                tools.jackson.databind.ObjectMapper mapper = new tools.jackson.databind.ObjectMapper();
                OpenApiConnector mockConnector = org.mockito.Mockito.mock(OpenApiConnector.class);
                org.mockito.Mockito.when(mockConnector.activeToolNames()).thenReturn(java.util.Set.of("payments__createPayment"));
                org.mockito.Mockito.when(mockConnector.findOperation("payments__createPayment"))
                        .thenReturn(java.util.Optional.of(op));
                org.mockito.Mockito.when(mockConnector.execute(org.mockito.ArgumentMatchers.any(), org.mockito.ArgumentMatchers.any()))
                        .thenReturn(new org.arrowcast.apilink.spi.ToolExecutionOutput(
                                200, "{\"ok\":true}".getBytes(java.nio.charset.StandardCharsets.UTF_8),
                                "application/json", "req-pay", java.util.OptionalLong.empty()));
                org.arrowcast.apilink.spi.CredentialProvider mockCreds =
                        org.mockito.Mockito.mock(org.arrowcast.apilink.spi.CredentialProvider.class);
                org.mockito.Mockito.when(mockCreds.resolve(org.mockito.ArgumentMatchers.any()))
                        .thenReturn(new org.arrowcast.apilink.spi.CredentialProvider.ResolvedCredential(
                                "X-Api-Key", "k", java.util.OptionalLong.empty()));

                org.arrowcast.apilink.gateway.ToolInvocationPipeline pipeline =
                        new org.arrowcast.apilink.gateway.ToolInvocationPipeline(
                                props,
                                mockConnector,
                                new org.arrowcast.apilink.gateway.Bucket4jRateLimiter(props),
                                mockCreds,
                                new org.arrowcast.apilink.gateway.JsonTruncator(mapper),
                                new org.arrowcast.apilink.gateway.PiiRedactor(props),
                                new org.arrowcast.apilink.gateway.AuditLogger(new io.micrometer.core.instrument.simple.SimpleMeterRegistry()),
                                mapper
                        );

                org.arrowcast.apilink.spi.ExecutionContext ctx = new org.arrowcast.apilink.spi.ExecutionContext(
                        "default", "MCP_CLIENT", "runtime-token", "c-1", "m-1", "r-1");

                // Valid card payment
                org.arrowcast.apilink.gateway.InvocationResult cardRes = pipeline.invoke(
                        new org.arrowcast.apilink.spi.ToolCall(
                                "payments__createPayment",
                                "payments",
                                Map.of("body", Map.of(
                                        "method", Map.of("type", "card", "last4", "4242"),
                                        "metadata", "invoice-1"
                                )),
                                ctx
                        ));
                assertThat(cardRes).isInstanceOf(org.arrowcast.apilink.gateway.InvocationResult.Completed.class);

                // Valid bank payment
                org.arrowcast.apilink.gateway.InvocationResult bankRes = pipeline.invoke(
                        new org.arrowcast.apilink.spi.ToolCall(
                                "payments__createPayment",
                                "payments",
                                Map.of("body", Map.of(
                                        "method", Map.of("type", "bank", "routingNumber", "110000000"),
                                        "metadata", 42
                                )),
                                ctx
                        ));
                assertThat(bankRes).isInstanceOf(org.arrowcast.apilink.gateway.InvocationResult.Completed.class);

                // Invalid union payload (missing required field for either branch) -> INVALID_ARGUMENTS
                org.arrowcast.apilink.gateway.InvocationResult invalidRes = pipeline.invoke(
                        new org.arrowcast.apilink.spi.ToolCall(
                                "payments__createPayment",
                                "payments",
                                Map.of("body", Map.of(
                                        "method", Map.of("type", "crypto", "wallet", "0x123"),
                                        "metadata", "ok"
                                )),
                                ctx
                        ));
                assertThat(invalidRes).isInstanceOf(org.arrowcast.apilink.gateway.InvocationResult.Denied.class);
                assertThat(((org.arrowcast.apilink.gateway.InvocationResult.Denied) invalidRes).code())
                        .isEqualTo(org.arrowcast.apilink.spi.ApiLinkException.ErrorCode.INVALID_ARGUMENTS);
            } finally {
                compactorLogger.detachAppender(appender);
            }
        } finally {
            Files.deleteIfExists(tempSpec);
        }
    }

    @Test
    @SuppressWarnings("unchecked")
    void convertsOas30BooleanExclusiveBoundsToDraft202012NumericBoundsAndValidates() throws Exception {
        String oas30Spec = """
                openapi: "3.0.3"
                info:
                  title: Bounds Spec
                  version: "1.0.0"
                paths:
                  /limits:
                    post:
                      operationId: setLimits
                      summary: Set numeric limits
                      requestBody:
                        required: true
                        content:
                          application/json:
                            schema:
                              type: object
                              required: [strictPositive, inclusiveMin, strictBelowMax, oas31Numeric]
                              properties:
                                strictPositive:
                                  type: integer
                                  minimum: 0
                                  exclusiveMinimum: true
                                inclusiveMin:
                                  type: integer
                                  minimum: 0
                                  exclusiveMinimum: false
                                strictBelowMax:
                                  type: number
                                  maximum: 100
                                  exclusiveMaximum: true
                                oas31Numeric:
                                  type: integer
                                  exclusiveMinimum: 5
                                  exclusiveMaximum: 10
                      responses:
                        "200":
                          description: OK
                """;
        Path tempSpec = Files.createTempFile("apilink-oas30-bounds-", ".yaml");
        try {
            byte[] bytes = oas30Spec.getBytes(java.nio.charset.StandardCharsets.UTF_8);
            Files.write(tempSpec, bytes);
            String sha = OpenApiCatalogLoader.sha256Hex(bytes);

            ApiLinkProperties props = propertiesForSpec(
                    tempSpec.toUri().toString(),
                    sha,
                    List.of("setLimits"),
                    List.of(),
                    List.of("payments__setLimits")
            );
            OpenApiCatalogLoader loader = new OpenApiCatalogLoader(props, new DefaultResourceLoader());
            OpenApiOperationSpec op = loader.loadAll().get("payments__setLimits");
            assertThat(op).isNotNull();

            Map<String, Object> body = (Map<String, Object>)
                    ((Map<String, Object>) op.inputJsonSchema().get("properties")).get("body");
            Map<String, Object> bodyProps = (Map<String, Object>) body.get("properties");

            assertThat((Map<String, Object>) bodyProps.get("strictPositive"))
                    .containsEntry("exclusiveMinimum", 0L)
                    .doesNotContainKey("minimum");
            assertThat((Map<String, Object>) bodyProps.get("inclusiveMin"))
                    .containsEntry("minimum", 0L)
                    .doesNotContainKey("exclusiveMinimum");
            assertThat((Map<String, Object>) bodyProps.get("strictBelowMax"))
                    .containsEntry("exclusiveMaximum", 100L)
                    .doesNotContainKey("maximum");
            assertThat((Map<String, Object>) bodyProps.get("oas31Numeric"))
                    .containsEntry("exclusiveMinimum", 5L)
                    .containsEntry("exclusiveMaximum", 10L);

            tools.jackson.databind.ObjectMapper mapper = new tools.jackson.databind.ObjectMapper();
            OpenApiConnector mockConnector = org.mockito.Mockito.mock(OpenApiConnector.class);
            org.mockito.Mockito.when(mockConnector.activeToolNames()).thenReturn(java.util.Set.of("payments__setLimits"));
            org.mockito.Mockito.when(mockConnector.findOperation("payments__setLimits"))
                    .thenReturn(java.util.Optional.of(op));
            org.mockito.Mockito.when(mockConnector.execute(org.mockito.ArgumentMatchers.any(), org.mockito.ArgumentMatchers.any()))
                    .thenReturn(new org.arrowcast.apilink.spi.ToolExecutionOutput(
                            200, "{\"ok\":true}".getBytes(java.nio.charset.StandardCharsets.UTF_8),
                            "application/json", "req-bounds", java.util.OptionalLong.empty()));
            org.arrowcast.apilink.spi.CredentialProvider mockCreds =
                    org.mockito.Mockito.mock(org.arrowcast.apilink.spi.CredentialProvider.class);
            org.mockito.Mockito.when(mockCreds.resolve(org.mockito.ArgumentMatchers.any()))
                    .thenReturn(new org.arrowcast.apilink.spi.CredentialProvider.ResolvedCredential(
                            "X-Api-Key", "k", java.util.OptionalLong.empty()));

            org.arrowcast.apilink.gateway.ToolInvocationPipeline pipeline =
                    new org.arrowcast.apilink.gateway.ToolInvocationPipeline(
                            props, mockConnector, new org.arrowcast.apilink.gateway.Bucket4jRateLimiter(props),
                            mockCreds, new org.arrowcast.apilink.gateway.JsonTruncator(mapper),
                            new org.arrowcast.apilink.gateway.PiiRedactor(props),
                            new org.arrowcast.apilink.gateway.AuditLogger(new io.micrometer.core.instrument.simple.SimpleMeterRegistry()),
                            mapper
                    );
            org.arrowcast.apilink.spi.ExecutionContext ctx = new org.arrowcast.apilink.spi.ExecutionContext(
                    "default", "MCP_CLIENT", "runtime-token", "c-1", "m-1", "r-1");

            // Valid strictly inside bounds
            org.arrowcast.apilink.gateway.InvocationResult valid = pipeline.invoke(new org.arrowcast.apilink.spi.ToolCall(
                    "payments__setLimits", "payments",
                    Map.of("body", Map.of(
                            "strictPositive", 1,
                            "inclusiveMin", 0,
                            "strictBelowMax", 99.5,
                            "oas31Numeric", 6
                    )),
                    ctx
            ));
            assertThat(valid).isInstanceOf(org.arrowcast.apilink.gateway.InvocationResult.Completed.class);

            // Violates OAS 3.0 exclusiveMinimum: true (0 is NOT > 0) -> INVALID_ARGUMENTS
            org.arrowcast.apilink.gateway.InvocationResult zeroViolatesExclusiveMin = pipeline.invoke(
                    new org.arrowcast.apilink.spi.ToolCall(
                            "payments__setLimits", "payments",
                            Map.of("body", Map.of(
                                    "strictPositive", 0,
                                    "inclusiveMin", 0,
                                    "strictBelowMax", 99.5,
                                    "oas31Numeric", 6
                            )),
                            ctx
                    ));
            assertThat(zeroViolatesExclusiveMin).isInstanceOf(org.arrowcast.apilink.gateway.InvocationResult.Denied.class);
            assertThat(((org.arrowcast.apilink.gateway.InvocationResult.Denied) zeroViolatesExclusiveMin).code())
                    .isEqualTo(org.arrowcast.apilink.spi.ApiLinkException.ErrorCode.INVALID_ARGUMENTS);

            // Violates OAS 3.0 exclusiveMaximum: true (100 is NOT < 100) -> INVALID_ARGUMENTS
            org.arrowcast.apilink.gateway.InvocationResult maxViolatesExclusiveMax = pipeline.invoke(
                    new org.arrowcast.apilink.spi.ToolCall(
                            "payments__setLimits", "payments",
                            Map.of("body", Map.of(
                                    "strictPositive", 1,
                                    "inclusiveMin", 0,
                                    "strictBelowMax", 100,
                                    "oas31Numeric", 6
                            )),
                            ctx
                    ));
            assertThat(maxViolatesExclusiveMax).isInstanceOf(org.arrowcast.apilink.gateway.InvocationResult.Denied.class);
            assertThat(((org.arrowcast.apilink.gateway.InvocationResult.Denied) maxViolatesExclusiveMax).code())
                    .isEqualTo(org.arrowcast.apilink.spi.ApiLinkException.ErrorCode.INVALID_ARGUMENTS);
        } finally {
            Files.deleteIfExists(tempSpec);
        }
    }

    @Test
    @SuppressWarnings("unchecked")
    void preservesAllOfEnumItemsAdditionalPropertiesMultiTypeArraysUnionSiblingsAndComplexEnumConst() throws Exception {
        String specYaml = """
                openapi: "3.1.0"
                info:
                  title: Fidelity Spec
                  version: "1.0.0"
                paths:
                  /items:
                    post:
                      operationId: createItem
                      requestBody:
                        required: true
                        content:
                          application/json:
                            schema:
                              type: object
                              properties:
                                status:
                                  description: Overridden status description
                                  allOf:
                                    - $ref: "#/components/schemas/StatusEnum"
                                strictObj:
                                  allOf:
                                    - type: object
                                      additionalProperties: false
                                      properties:
                                        a: { type: string }
                                    - type: object
                                      properties:
                                        b: { type: integer }
                                tagsAllOf:
                                  allOf:
                                    - type: array
                                      items: { type: string }
                                flexibleId:
                                  type: ["string", "integer"]
                                complexEnum:
                                  enum:
                                    - ["x", 1]
                                    - { "k": "v" }
                                complexConst:
                                  const:
                                    nested: [1, 2]
                                parentWithUnion:
                                  type: object
                                  required: [commonId]
                                  additionalProperties: false
                                  properties:
                                    commonId: { type: string }
                                    kind: { type: string }
                                  oneOf:
                                    - required: [kind]
                                      properties:
                                        kind: { const: "a" }
                                    - required: [kind]
                                      properties:
                                        kind: { const: "b" }
                      responses:
                        "200":
                          description: OK
                components:
                  schemas:
                    StatusEnum:
                      type: string
                      enum: ["OPEN", "CLOSED"]
                      default: "OPEN"
                """;
        Path tempSpec = Files.createTempFile("apilink-fidelity-spec-", ".yaml");
        try {
            byte[] bytes = specYaml.getBytes(java.nio.charset.StandardCharsets.UTF_8);
            Files.write(tempSpec, bytes);
            String sha = OpenApiCatalogLoader.sha256Hex(bytes);

            ApiLinkProperties props = propertiesForSpec(
                    tempSpec.toUri().toString(), sha,
                    List.of("createItem"), List.of(), List.of("payments__createItem"));
            OpenApiOperationSpec op = new OpenApiCatalogLoader(props, new DefaultResourceLoader())
                    .loadAll().get("payments__createItem");
            assertThat(op).isNotNull();

            Map<String, Object> body = (Map<String, Object>)
                    ((Map<String, Object>) op.inputJsonSchema().get("properties")).get("body");
            Map<String, Object> bodyProps = (Map<String, Object>) body.get("properties");

            // 1. allOf wrapping $ref preserves enum, default, type, and parent description
            Map<String, Object> statusSchema = (Map<String, Object>) bodyProps.get("status");
            assertThat(statusSchema)
                    .containsEntry("type", "string")
                    .containsEntry("description", "Overridden status description")
                    .containsEntry("default", "OPEN");
            assertThat((List<Object>) statusSchema.get("enum")).containsExactly("OPEN", "CLOSED");

            // 2. allOf preserves additionalProperties: false and array items
            assertThat((Map<String, Object>) bodyProps.get("strictObj"))
                    .containsEntry("additionalProperties", false);
            assertThat((Map<String, Object>) bodyProps.get("tagsAllOf"))
                    .containsEntry("type", "array")
                    .containsKey("items");

            // 3. OAS 3.1 multi-type array preserved as List<String> (not collapsed to "object")
            assertThat(((Map<String, Object>) bodyProps.get("flexibleId")).get("type"))
                    .isEqualTo(List.of("string", "integer"));

            // 4. Complex array/object enum & const values compiled without JsonNodeException
            assertThat((List<Object>) ((Map<String, Object>) bodyProps.get("complexEnum")).get("enum"))
                    .containsExactly(List.of("x", 1L), Map.of("k", "v"));
            assertThat(((Map<String, Object>) bodyProps.get("complexConst")).get("const"))
                    .isEqualTo(Map.of("nested", List.of(1L, 2L)));

            // 5. compactUnion preserves sibling type, properties, required, and additionalProperties
            Map<String, Object> unionSchema = (Map<String, Object>) bodyProps.get("parentWithUnion");
            assertThat(unionSchema)
                    .containsEntry("type", "object")
                    .containsEntry("additionalProperties", false)
                    .containsKey("oneOf")
                    .containsKey("properties");
            assertThat((List<String>) unionSchema.get("required")).containsExactly("commonId");

            // 6. Validate multi-type array end-to-end through ToolInvocationPipeline
            tools.jackson.databind.ObjectMapper mapper = new tools.jackson.databind.ObjectMapper();
            OpenApiConnector mockConnector = org.mockito.Mockito.mock(OpenApiConnector.class);
            org.mockito.Mockito.when(mockConnector.activeToolNames()).thenReturn(java.util.Set.of("payments__createItem"));
            org.mockito.Mockito.when(mockConnector.findOperation("payments__createItem"))
                    .thenReturn(java.util.Optional.of(op));
            org.mockito.Mockito.when(mockConnector.execute(org.mockito.ArgumentMatchers.any(), org.mockito.ArgumentMatchers.any()))
                    .thenReturn(new org.arrowcast.apilink.spi.ToolExecutionOutput(
                            200, "{\"ok\":true}".getBytes(java.nio.charset.StandardCharsets.UTF_8),
                            "application/json", "req-fid", java.util.OptionalLong.empty()));
            org.arrowcast.apilink.spi.CredentialProvider mockCreds =
                    org.mockito.Mockito.mock(org.arrowcast.apilink.spi.CredentialProvider.class);
            org.mockito.Mockito.when(mockCreds.resolve(org.mockito.ArgumentMatchers.any()))
                    .thenReturn(new org.arrowcast.apilink.spi.CredentialProvider.ResolvedCredential(
                            "X-Api-Key", "k", java.util.OptionalLong.empty()));
            org.arrowcast.apilink.gateway.ToolInvocationPipeline pipeline =
                    new org.arrowcast.apilink.gateway.ToolInvocationPipeline(
                            props, mockConnector, new org.arrowcast.apilink.gateway.Bucket4jRateLimiter(props),
                            mockCreds, new org.arrowcast.apilink.gateway.JsonTruncator(mapper),
                            new org.arrowcast.apilink.gateway.PiiRedactor(props),
                            new org.arrowcast.apilink.gateway.AuditLogger(new io.micrometer.core.instrument.simple.SimpleMeterRegistry()),
                            mapper);
            org.arrowcast.apilink.spi.ExecutionContext ctx = new org.arrowcast.apilink.spi.ExecutionContext(
                    "default", "MCP_CLIENT", "runtime-token", "c-1", "m-1", "r-1");

            assertThat(pipeline.invoke(new org.arrowcast.apilink.spi.ToolCall(
                    "payments__createItem", "payments", Map.of("body", Map.of("flexibleId", "abc", "status", "OPEN")), ctx)))
                    .isInstanceOf(org.arrowcast.apilink.gateway.InvocationResult.Completed.class);
            assertThat(pipeline.invoke(new org.arrowcast.apilink.spi.ToolCall(
                    "payments__createItem", "payments", Map.of("body", Map.of("flexibleId", 42)), ctx)))
                    .isInstanceOf(org.arrowcast.apilink.gateway.InvocationResult.Completed.class);
            // Invalid enum value rejected because allOf preserved enum!
            assertThat(pipeline.invoke(new org.arrowcast.apilink.spi.ToolCall(
                    "payments__createItem", "payments", Map.of("body", Map.of("status", "INVALID_STATUS")), ctx)))
                    .isInstanceOf(org.arrowcast.apilink.gateway.InvocationResult.Denied.class);
            // Boolean rejected by ["string", "integer"]!
            assertThat(pipeline.invoke(new org.arrowcast.apilink.spi.ToolCall(
                    "payments__createItem", "payments", Map.of("body", Map.of("flexibleId", true)), ctx)))
                    .isInstanceOf(org.arrowcast.apilink.gateway.InvocationResult.Denied.class);
        } finally {
            Files.deleteIfExists(tempSpec);
        }
    }

    @Test
    void failsBootWhenPathTemplatePlaceholderHasNoDeclaredInPathParameter() throws Exception {
        String brokenPathSpec = """
                openapi: "3.0.3"
                info:
                  title: Broken Path Spec
                  version: "1.0.0"
                paths:
                  /orders/{orderId}:
                    get:
                      operationId: getOrder
                      parameters:
                        - name: wrongParamName
                          in: path
                          required: true
                          schema: { type: string }
                      responses:
                        "200":
                          description: OK
                """;
        Path tempSpec = Files.createTempFile("apilink-broken-path-", ".yaml");
        try {
            byte[] bytes = brokenPathSpec.getBytes(java.nio.charset.StandardCharsets.UTF_8);
            Files.write(tempSpec, bytes);
            String sha = OpenApiCatalogLoader.sha256Hex(bytes);

            ApiLinkProperties props = propertiesForSpec(
                    tempSpec.toUri().toString(), sha, List.of("getOrder"), List.of(), List.of());
            OpenApiCatalogLoader loader = new OpenApiCatalogLoader(props, new DefaultResourceLoader());

            assertThatThrownBy(loader::loadAll)
                    .isInstanceOf(IllegalStateException.class)
                    .hasMessageContaining("{orderId}")
                    .hasMessageContaining("in: path");
        } finally {
            Files.deleteIfExists(tempSpec);
        }
    }

    @Test
    @SuppressWarnings("unchecked")
    void rejectsExternalRefBeyondMaxDepthPreservesRefSiblingDescriptionDecodesPointerAndMergesHeadersCaseInsensitively()
            throws Exception {
        // 1. External $ref buried at depth 9 (> MAX_DEPTH = 8) must still fail boot closed
        String deepExternalRefSpec = """
                openapi: "3.1.0"
                info: { title: Deep Ref, version: "1.0.0" }
                paths:
                  /deep:
                    post:
                      operationId: deepOp
                      requestBody:
                        required: true
                        content:
                          application/json:
                            schema:
                              type: object
                              properties:
                                l1: { type: object, properties: {
                                  l2: { type: object, properties: {
                                    l3: { type: object, properties: {
                                      l4: { type: object, properties: {
                                        l5: { type: object, properties: {
                                          l6: { type: object, properties: {
                                            l7: { type: object, properties: {
                                              l8: { type: object, properties: {
                                                l9: { $ref: "https://evil.example.com/secret.json" }
                                              } }
                                            } }
                                          } }
                                        } }
                                      } }
                                    } }
                                  } }
                                } }
                      responses:
                        "200": { description: OK }
                """;
        Path deepFile = Files.createTempFile("apilink-deep-ref-", ".yaml");
        try {
            byte[] bytes = deepExternalRefSpec.getBytes(java.nio.charset.StandardCharsets.UTF_8);
            Files.write(deepFile, bytes);
            ApiLinkProperties props = propertiesForSpec(
                    deepFile.toUri().toString(), OpenApiCatalogLoader.sha256Hex(bytes),
                    List.of("deepOp"), List.of(), List.of("payments__deepOp"));
            assertThatThrownBy(() -> new OpenApiCatalogLoader(props, new DefaultResourceLoader()).loadAll())
                    .isInstanceOf(IllegalStateException.class)
                    .hasMessageContaining("Non-local OpenAPI $ref is forbidden");
        } finally {
            Files.deleteIfExists(deepFile);
        }

        // 2. Percent-encoded local $ref, OAS 3.1 sibling description on $ref, and case-insensitive header merge
        String refAndHeaderSpec = """
                openapi: "3.1.0"
                info: { title: Ref And Headers, version: "1.0.0" }
                paths:
                  /records:
                    parameters:
                      - name: X-Tenant
                        in: header
                        required: false
                        schema: { type: string }
                    get:
                      operationId: getRecords
                      parameters:
                        - name: x-tenant
                          in: header
                          required: true
                          schema:
                            $ref: "#/components/schemas/Tenant%20Code"
                            description: Operation-level sibling description
                      responses:
                        "200": { description: OK }
                components:
                  schemas:
                    "Tenant Code":
                      type: string
                      pattern: "^[A-Z]{2}$"
                """;
        Path refFile = Files.createTempFile("apilink-ref-header-", ".yaml");
        try {
            byte[] bytes = refAndHeaderSpec.getBytes(java.nio.charset.StandardCharsets.UTF_8);
            Files.write(refFile, bytes);
            ApiLinkProperties props = propertiesForSpec(
                    refFile.toUri().toString(), OpenApiCatalogLoader.sha256Hex(bytes),
                    List.of("getRecords"), List.of(), List.of());
            OpenApiOperationSpec op = new OpenApiCatalogLoader(props, new DefaultResourceLoader())
                    .loadAll().get("payments__getRecords");
            assertThat(op).isNotNull();
            // Case-insensitive header dedup merges X-Tenant and x-tenant into a single header parameter
            assertThat(op.parameters()).hasSize(1);
            assertThat(op.parameters().getFirst().required()).isTrue();
            assertThat(op.parameters().getFirst().schema())
                    .containsEntry("type", "string")
                    .containsEntry("pattern", "^[A-Z]{2}$")
                    .containsEntry("description", "Operation-level sibling description");
        } finally {
            Files.deleteIfExists(refFile);
        }
    }

    @Test
    void parsesJsonSpecsViaJsonMapperIncludingBomAndMultiMegabyteSpec() throws Exception {
        // Build a >2 MiB OpenAPI 3.0 JSON spec with UTF-8 BOM + unused schemas to verify JsonMapper fast-path
        StringBuilder sb = new StringBuilder(2_300_000);
        sb.append("{\"openapi\":\"3.0.3\",\"info\":{\"title\":\"Large JSON Spec\",\"version\":\"1.0.0\"},");
        sb.append("\"paths\":{\"/tweets\":{\"get\":{\"operationId\":\"listTweets\",\"parameters\":[");
        sb.append("{\"name\":\"tweet.fields\",\"in\":\"query\",\"style\":\"form\",\"explode\":false,");
        sb.append("\"schema\":{\"type\":\"array\",\"items\":{\"type\":\"string\"}}}");
        sb.append("],\"responses\":{\"200\":{\"description\":\"OK\"}}}}},\"components\":{\"schemas\":{");
        String filler = "d".repeat(1000);
        for (int i = 0; i < 2100; i++) {
            if (i > 0) {
                sb.append(',');
            }
            sb.append("\"Unused").append(i).append("\":{\"type\":\"string\",\"description\":\"").append(filler).append("\"}");
        }
        sb.append("}}}");

        byte[] jsonBytes = sb.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8);
        byte[] withBom = new byte[jsonBytes.length + 3];
        withBom[0] = (byte) 0xEF;
        withBom[1] = (byte) 0xBB;
        withBom[2] = (byte) 0xBF;
        System.arraycopy(jsonBytes, 0, withBom, 3, jsonBytes.length);

        assertThat(OpenApiCatalogLoader.isJsonSpec("file:/tmp/spec.json", jsonBytes)).isTrue();
        assertThat(OpenApiCatalogLoader.isJsonSpec("file:/tmp/spec.spec", withBom)).isTrue();
        assertThat(OpenApiCatalogLoader.isJsonSpec("file:/tmp/spec.yaml", "openapi: 3.0.3".getBytes())).isFalse();

        Path tempJson = Files.createTempFile("apilink-large-json-", ".json");
        try {
            Files.write(tempJson, withBom);
            ApiLinkProperties props = propertiesForSpec(
                    tempJson.toUri().toString(),
                    OpenApiCatalogLoader.sha256Hex(withBom),
                    List.of("listTweets"), List.of(), List.of());

            Map<String, OpenApiOperationSpec> catalog = new OpenApiCatalogLoader(props, new DefaultResourceLoader()).loadAll();
            OpenApiOperationSpec op = catalog.get("payments__listTweets");
            assertThat(op).isNotNull();
            assertThat(op.parameters()).hasSize(1);
            assertThat(op.parameters().getFirst().name()).isEqualTo("tweet.fields");
            assertThat(op.parameters().getFirst().style()).isEqualTo("form");
            assertThat(op.parameters().getFirst().explode()).isFalse();
        } finally {
            Files.deleteIfExists(tempJson);
        }
    }

    @Test
    void rejectsUnsupportedQueryParameterStyleAtBoot() throws Exception {
        String deepObjectSpec = """
                openapi: "3.0.3"
                info: { title: Bad Style, version: "1.0.0" }
                paths:
                  /search:
                    get:
                      operationId: searchItems
                      parameters:
                        - name: filter
                          in: query
                          style: deepObject
                          explode: true
                          schema: { type: object }
                      responses:
                        "200": { description: OK }
                """;
        Path tempSpec = Files.createTempFile("apilink-bad-style-", ".yaml");
        try {
            byte[] bytes = deepObjectSpec.getBytes(java.nio.charset.StandardCharsets.UTF_8);
            Files.write(tempSpec, bytes);
            ApiLinkProperties props = propertiesForSpec(
                    tempSpec.toUri().toString(), OpenApiCatalogLoader.sha256Hex(bytes),
                    List.of("searchItems"), List.of(), List.of());
            assertThatThrownBy(() -> new OpenApiCatalogLoader(props, new DefaultResourceLoader()).loadAll())
                    .isInstanceOf(IllegalStateException.class)
                    .hasMessageContaining("Unsupported query parameter style")
                    .hasMessageContaining("deepObject");
        } finally {
            Files.deleteIfExists(tempSpec);
        }
    }

    @Test
    void sanitizesOperationIdsResolvesAliasesDetectsPreFilterCollisionsSupportsPlusJsonAndValidatesProjections()
            throws Exception {
        String realWorldSpec = """
                openapi: "3.0.3"
                info: { title: Real World Spec, version: "1.0.0" }
                paths:
                  /repos/{owner}/{repo}:
                    get:
                      operationId: repos/get
                      parameters:
                        - name: owner
                          in: path
                          required: true
                          schema: { type: string }
                        - name: repo
                          in: path
                          required: true
                          schema: { type: string }
                      responses:
                        "200": { description: OK }
                    patch:
                      operationId: repos/update
                      parameters:
                        - name: owner
                          in: path
                          required: true
                          schema: { type: string }
                        - name: repo
                          in: path
                          required: true
                          schema: { type: string }
                      requestBody:
                        required: true
                        content:
                          application/merge-patch+json:
                            schema:
                              type: object
                              properties: { description: { type: string } }
                      responses:
                        "200": { description: OK }
                  /customers:
                    get:
                      operationId: v1.customers.list
                      responses:
                        "200": { description: OK }
                    post:
                      operationId: v1.customers.create
                      requestBody:
                        required: true
                        content:
                          application/vnd.api+json:
                            schema:
                              type: object
                              properties: { name: { type: string } }
                      responses:
                        "201": { description: Created }
                  /collide:
                    post:
                      operationId: repos.get
                      responses:
                        "200": { description: OK }
                  /empty-id:
                    get:
                      operationId: "///"
                      responses:
                        "200": { description: OK }
                """;
        Path tempSpec = Files.createTempFile("apilink-real-world-", ".yaml");
        try {
            byte[] bytes = realWorldSpec.getBytes(java.nio.charset.StandardCharsets.UTF_8);
            Files.write(tempSpec, bytes);
            String sha = OpenApiCatalogLoader.sha256Hex(bytes);

            // 1. Sanitization + explicit alias + +json bodies + valid service-local projection
            ApiLinkProperties validProps = propertiesForSpec(
                    tempSpec.toUri().toString(), sha,
                    new ApiLinkProperties.ExposeConfig(
                            List.of("repos/get", "repos/update", "v1.customers.list", "v1.customers.create"),
                            List.of(),
                            List.of("payments__repos_update", "payments__createCustomer"),
                            List.of(
                                    new ApiLinkProperties.ToolNameAlias("repos/get", "getRepo"),
                                    new ApiLinkProperties.ToolNameAlias("v1.customers.create", "createCustomer")
                            ),
                            Map.of("payments__getRepo", new ApiLinkProperties.ResponseProjectionConfig(
                                    List.of("id", "full_name"), List.of()))
                    ));
            Map<String, OpenApiOperationSpec> catalog =
                    new OpenApiCatalogLoader(validProps, new DefaultResourceLoader()).loadAll();

            assertThat(catalog.keySet()).containsExactlyInAnyOrder(
                    "payments__getRepo",
                    "payments__repos_update",
                    "payments__v1_customers_list",
                    "payments__createCustomer"
            );
            assertThat(catalog.get("payments__repos_update").requestBodyContentType())
                    .isEqualTo("application/merge-patch+json");
            assertThat(catalog.get("payments__createCustomer").requestBodyContentType())
                    .isEqualTo("application/vnd.api+json");

            // 2. Empty sanitized operationId fails closed recommending tool-name-aliases
            ApiLinkProperties emptyIdProps = propertiesForSpec(
                    tempSpec.toUri().toString(), sha,
                    new ApiLinkProperties.ExposeConfig(List.of("///"), List.of(), List.of()));
            assertThatThrownBy(() -> new OpenApiCatalogLoader(emptyIdProps, new DefaultResourceLoader()).loadAll())
                    .isInstanceOf(IllegalStateException.class)
                    .hasMessageContaining("sanitizes to an empty tool name")
                    .hasMessageContaining("tool-name-aliases");

            // 3. Pre-filter collision between GET repos/get and un-opted POST repos.get fails closed!
            ApiLinkProperties collisionProps = propertiesForSpec(
                    tempSpec.toUri().toString(), sha,
                    new ApiLinkProperties.ExposeConfig(List.of("repos/get", "repos.get"), List.of(), List.of()));
            assertThatThrownBy(() -> new OpenApiCatalogLoader(collisionProps, new DefaultResourceLoader()).loadAll())
                    .isInstanceOf(IllegalStateException.class)
                    .hasMessageContaining("Colliding compiled tool name")
                    .hasMessageContaining("repos/get")
                    .hasMessageContaining("repos.get");

            // 4. Alias targeting un-opted WRITE fails closed
            ApiLinkProperties unoptedWriteAlias = propertiesForSpec(
                    tempSpec.toUri().toString(), sha,
                    new ApiLinkProperties.ExposeConfig(
                            List.of("repos/get", "repos/update"),
                            List.of(),
                            List.of(),
                            List.of(new ApiLinkProperties.ToolNameAlias("repos/update", "patchRepo")),
                            Map.of()
                    ));
            assertThatThrownBy(() -> new OpenApiCatalogLoader(unoptedWriteAlias, new DefaultResourceLoader()).loadAll())
                    .isInstanceOf(IllegalStateException.class)
                    .hasMessageContaining("un-opted WRITE");

            // 5. Dangling / cross-service response-projections key fails closed
            ApiLinkProperties danglingProj = propertiesForSpec(
                    tempSpec.toUri().toString(), sha,
                    new ApiLinkProperties.ExposeConfig(
                            List.of("v1.customers.list"),
                            List.of(),
                            List.of(),
                            List.of(),
                            Map.of("other_service__getRepo", new ApiLinkProperties.ResponseProjectionConfig(
                                    List.of("id"), List.of()))
                    ));
            assertThatThrownBy(() -> new OpenApiCatalogLoader(danglingProj, new DefaultResourceLoader()).loadAll())
                    .isInstanceOf(IllegalStateException.class)
                    .hasMessageContaining("expose.response-projections")
                    .hasMessageContaining("other_service__getRepo");
        } finally {
            Files.deleteIfExists(tempSpec);
        }
    }

    private static ApiLinkProperties propertiesForSpec(
            String specPath,
            String sha256,
            ApiLinkProperties.ExposeConfig expose
    ) {
        ApiLinkProperties.DefaultsProperties defaults = new ApiLinkProperties.DefaultsProperties(
                25, 200, 3000, 15000, 1_048_576, 24_576,
                new ApiLinkProperties.RateLimitProperties(60, 5, 30),
                ApiLinkProperties.PiiRedactionProperties.standard(),
                new ApiLinkProperties.AuditProperties(false)
        );
        ApiLinkProperties.AuthConfig auth = new ApiLinkProperties.AuthConfig(
                ApiLinkProperties.AuthConfig.TYPE_STATIC_HEADER,
                null, null, null, null, null, null, null, null, null, null, null,
                "X-Api-Key", "", "test-key"
        );
        ApiLinkProperties.ServiceConfig service = new ApiLinkProperties.ServiceConfig(
                specPath, sha256, "https://api.payments.example.com", List.of("api.payments.example.com"),
                3000, 15000, auth, expose
        );
        return new ApiLinkProperties(
                1,
                new ApiLinkProperties.SecurityProperties(List.of("m".repeat(32)), List.of("a".repeat(32)), 65536, List.of()),
                new ApiLinkProperties.OAuthProperties(false, "", 300, 30, "v1", Map.of()),
                defaults,
                Map.of("payments", service)
        );
    }

    private static ApiLinkProperties propertiesForSpec(
            String specPath,
            String sha256,
            List<String> operationIds,
            List<String> readOverrides,
            List<String> enabledWriteTools
    ) {
        ApiLinkProperties.DefaultsProperties defaults = new ApiLinkProperties.DefaultsProperties(
                25,
                200,
                3000,
                15000,
                1_048_576,
                24_576,
                new ApiLinkProperties.RateLimitProperties(60, 5, 30),
                ApiLinkProperties.PiiRedactionProperties.standard(),
                new ApiLinkProperties.AuditProperties(false)
        );
        ApiLinkProperties.AuthConfig auth = new ApiLinkProperties.AuthConfig(
                ApiLinkProperties.AuthConfig.TYPE_STATIC_HEADER,
                null, null, null, null, null, null, null, null, null, null, null,
                "X-Api-Key", "", "test-key"
        );
        ApiLinkProperties.ServiceConfig service = new ApiLinkProperties.ServiceConfig(
                specPath,
                sha256,
                "https://api.payments.example.com",
                List.of("api.payments.example.com"),
                3000,
                15000,
                auth,
                new ApiLinkProperties.ExposeConfig(operationIds, readOverrides, enabledWriteTools)
        );
        return new ApiLinkProperties(
                1,
                new ApiLinkProperties.SecurityProperties(List.of("m".repeat(32)), List.of("a".repeat(32)), 65536, List.of()),
                new ApiLinkProperties.OAuthProperties(false, "", 300, 30, "v1", Map.of()),
                defaults,
                Map.of("payments", service)
        );
    }

    private static ApiLinkProperties propertiesForCatalog(
            String sha256,
            int maxToolsPerService,
            List<String> operationIds,
            List<String> readOverrides,
            List<String> enabledWriteTools
    ) {
        ApiLinkProperties.DefaultsProperties defaults = new ApiLinkProperties.DefaultsProperties(
                maxToolsPerService,
                200,
                3000,
                15000,
                1_048_576,
                24_576,
                new ApiLinkProperties.RateLimitProperties(60, 5, 30),
                ApiLinkProperties.PiiRedactionProperties.standard(),
                new ApiLinkProperties.AuditProperties(false)
        );
        ApiLinkProperties.AuthConfig auth = new ApiLinkProperties.AuthConfig(
                ApiLinkProperties.AuthConfig.TYPE_STATIC_HEADER,
                null, null, null, null, null, null, null, null, null, null, null,
                "X-Api-Key", "", "test-key"
        );
        ApiLinkProperties.ServiceConfig service = new ApiLinkProperties.ServiceConfig(
                FIXTURE_PATH,
                sha256,
                "https://api.catalog.example.com",
                List.of("api.catalog.example.com"),
                3000,
                15000,
                auth,
                new ApiLinkProperties.ExposeConfig(operationIds, readOverrides, enabledWriteTools)
        );
        return new ApiLinkProperties(
                1,
                new ApiLinkProperties.SecurityProperties(List.of("m".repeat(32)), List.of("a".repeat(32)), 65536, List.of()),
                new ApiLinkProperties.OAuthProperties(false, "", 300, 30, "v1", Map.of()),
                defaults,
                Map.of("catalog", service)
        );
    }
}
