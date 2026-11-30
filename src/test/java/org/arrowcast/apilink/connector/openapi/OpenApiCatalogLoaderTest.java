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
