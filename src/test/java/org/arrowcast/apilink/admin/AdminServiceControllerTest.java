package org.arrowcast.apilink.admin;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.arrowcast.apilink.config.ApiLinkProperties;
import org.arrowcast.apilink.connector.openapi.OpenApiConnector;
import org.arrowcast.apilink.connector.openapi.OpenApiOperationSpec;
import org.arrowcast.apilink.spi.ActionType;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseEntity;
import org.springframework.mock.web.MockHttpServletRequest;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

class AdminServiceControllerTest {

    private static final String SPEC_SHA256 =
            "e1aaf788e85cc2f8d6ff5dc9e4441338c07ff3b7c5ab96a097e40bf397b723f8";

    @Test
    void returnsDeterministicallySortedSecretFreeCatalogWithSecurityHeaders() {
        Map<String, ApiLinkProperties.ServiceConfig> services = new LinkedHashMap<>();
        // Deliberately insert in reverse alphabetical order to assert deterministic sorting
        services.put("zeta", new ApiLinkProperties.ServiceConfig(
                "file:/var/secrets/internal-zeta-spec.yaml",
                SPEC_SHA256,
                "https://api.zeta.example.com",
                List.of("api.zeta.example.com", "auth.zeta.example.com"),
                2500,
                12000,
                new ApiLinkProperties.AuthConfig(
                        "oauth2-client-credentials",
                        null,
                        "https://auth.zeta.example.com/oauth/token",
                        "zeta-client-id",
                        "super-secret-zeta-client-secret",
                        "client_secret_basic",
                        List.of("data.read"),
                        " ",
                        null,
                        60,
                        Map.of(),
                        Map.of("audience", "https://api.zeta.example.com"),
                        null,
                        null,
                        null
                ),
                new ApiLinkProperties.ExposeConfig(
                        List.of("listItems", "createItem"),
                        List.of(),
                        List.of("zeta__createItem"),
                        List.of(),
                        Map.of("zeta__listItems", new ApiLinkProperties.ResponseProjectionConfig(
                                List.of("items[].id"), List.of()))
                ),
                Map.of("X-Zeta-Version", "2026-12", "Accept", "application/vnd.zeta+json"),
                32_768,
                new ApiLinkProperties.ServiceRateLimitOverride(120, 10, 60),
                new ApiLinkProperties.ServicePiiRedactionOverride(
                        List.of("taxId", "iban"), Map.of("acct", "ACCT-[0-9]{6}"))
        ));
        services.put("alpha", new ApiLinkProperties.ServiceConfig(
                "file:/etc/apilink/private/alpha-spec.yaml",
                SPEC_SHA256,
                "https://api.alpha.example.com",
                List.of("api.alpha.example.com"),
                null,
                null,
                new ApiLinkProperties.AuthConfig(
                        "static-header",
                        null,
                        null,
                        null,
                        null,
                        null,
                        List.of(),
                        null,
                        null,
                        null,
                        Map.of(),
                        Map.of(),
                        "X-Api-Key",
                        "Token ",
                        "super-secret-static-api-key-value"
                ),
                new ApiLinkProperties.ExposeConfig(List.of("listStock"), List.of(), List.of())
        ));

        ApiLinkProperties properties = new ApiLinkProperties(
                1,
                new ApiLinkProperties.SecurityProperties(List.of("m".repeat(32)), List.of("a".repeat(32)), 65536, List.of()),
                new ApiLinkProperties.OAuthProperties(false, "", 300, 30, "v1", Map.of()),
                ApiLinkProperties.DefaultsProperties.standard(),
                services
        );

        OpenApiOperationSpec zetaCreate = new OpenApiOperationSpec(
                "zeta__createItem", "zeta", "Create item", "POST", "/items",
                ActionType.WRITE, List.of(), "application/json", true, Map.of());
        OpenApiOperationSpec zetaList = new OpenApiOperationSpec(
                "zeta__listItems", "zeta", "List items", "GET", "/items",
                ActionType.READ, List.of(), null, false, Map.of());
        OpenApiOperationSpec alphaList = new OpenApiOperationSpec(
                "alpha__listStock", "alpha", "List stock", "GET", "/stock",
                ActionType.READ, List.of(), null, false, Map.of());

        OpenApiConnector connector = mock(OpenApiConnector.class);
        when(connector.listOperationsForService("alpha")).thenReturn(List.of(alphaList));
        when(connector.listOperationsForService("zeta")).thenReturn(List.of(zetaCreate, zetaList));

        AdminServiceController controller = new AdminServiceController(properties, connector);
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/admin/services");
        request.addHeader("X-Correlation-Id", "corr-admin-services-1");

        ResponseEntity<AdminServiceController.ServicesCatalogResponse> response = controller.listServices(request);

        assertThat(response.getStatusCode().value()).isEqualTo(200);
        assertThat(response.getHeaders().getFirst(HttpHeaders.CACHE_CONTROL)).isEqualTo("no-store");
        assertThat(response.getHeaders().getFirst("Referrer-Policy")).isEqualTo("no-referrer");
        assertThat(response.getHeaders().getFirst("X-Correlation-Id")).isEqualTo("corr-admin-services-1");

        ObjectMapper mapper = new ObjectMapper();
        String json = mapper.writeValueAsString(response.getBody());

        // Must never leak secrets, default-header values, or raw local filesystem spec paths
        assertThat(json)
                .doesNotContain("super-secret-zeta-client-secret")
                .doesNotContain("super-secret-static-api-key-value")
                .doesNotContain("application/vnd.zeta+json")
                .doesNotContain("2026-12")
                .doesNotContain("internal-zeta-spec.yaml")
                .doesNotContain("alpha-spec.yaml")
                .doesNotContain("specPath");

        JsonNode root = mapper.readTree(json);
        assertThat(root.get("schemaVersion").intValue()).isEqualTo(1);
        assertThat(root.get("oauthEnabled").booleanValue()).isFalse();
        assertThat(root.get("services")).hasSize(2);

        JsonNode first = root.get("services").get(0);
        assertThat(first.get("serviceId").asString()).isEqualTo("alpha");
        assertThat(first.get("authType").asString()).isEqualTo("static-header");
        assertThat(first.get("baseUrl").asString()).isEqualTo("https://api.alpha.example.com");
        assertThat(first.get("specSha256").asString()).isEqualTo(SPEC_SHA256);
        assertThat(first.get("defaultHeaderNames")).isEmpty();
        assertThat(first.get("connectTimeoutMs").intValue()).isEqualTo(3000);
        assertThat(first.get("readTimeoutMs").intValue()).isEqualTo(15000);
        assertThat(first.get("maxResponseReturnBytes").intValue()).isEqualTo(24576);
        assertThat(first.get("rateLimit").get("readPerMinute").intValue()).isEqualTo(60);
        assertThat(first.get("rateLimit").get("writePerMinute").intValue()).isEqualTo(5);
        assertThat(first.get("rateLimit").get("writePerHour").intValue()).isEqualTo(30);
        assertThat(first.get("piiRedaction").get("enabled").booleanValue()).isTrue();
        assertThat(first.get("piiRedaction").get("extraFieldNamesCount").intValue()).isZero();
        assertThat(first.get("piiRedaction").get("extraCustomPatternsCount").intValue()).isZero();
        assertThat(first.get("activeToolCount").intValue()).isEqualTo(1);
        assertThat(first.get("tools").get(0).get("toolName").asString()).isEqualTo("alpha__listStock");
        assertThat(first.get("tools").get(0).get("actionType").asString()).isEqualTo("READ");
        assertThat(first.get("tools").get(0).get("httpMethod").asString()).isEqualTo("GET");
        assertThat(first.get("tools").get(0).get("pathTemplate").asString()).isEqualTo("/stock");
        assertThat(first.get("tools").get(0).get("hasResponseProjection").booleanValue()).isFalse();

        JsonNode second = root.get("services").get(1);
        assertThat(second.get("serviceId").asString()).isEqualTo("zeta");
        assertThat(second.get("authType").asString()).isEqualTo("oauth2-client-credentials");
        assertThat(second.get("defaultHeaderNames")).hasSize(2);
        assertThat(second.get("defaultHeaderNames").get(0).asString()).isEqualTo("Accept");
        assertThat(second.get("defaultHeaderNames").get(1).asString()).isEqualTo("X-Zeta-Version");
        assertThat(second.get("connectTimeoutMs").intValue()).isEqualTo(2500);
        assertThat(second.get("readTimeoutMs").intValue()).isEqualTo(12000);
        assertThat(second.get("maxResponseReturnBytes").intValue()).isEqualTo(32768);
        assertThat(second.get("rateLimit").get("readPerMinute").intValue()).isEqualTo(120);
        assertThat(second.get("rateLimit").get("writePerMinute").intValue()).isEqualTo(10);
        assertThat(second.get("rateLimit").get("writePerHour").intValue()).isEqualTo(60);
        assertThat(second.get("piiRedaction").get("extraFieldNamesCount").intValue()).isEqualTo(2);
        assertThat(second.get("piiRedaction").get("extraCustomPatternsCount").intValue()).isEqualTo(1);
        assertThat(second.get("activeToolCount").intValue()).isEqualTo(2);
        assertThat(second.get("tools").get(0).get("toolName").asString()).isEqualTo("zeta__createItem");
        assertThat(second.get("tools").get(0).get("hasResponseProjection").booleanValue()).isFalse();
        assertThat(second.get("tools").get(1).get("toolName").asString()).isEqualTo("zeta__listItems");
        assertThat(second.get("tools").get(1).get("hasResponseProjection").booleanValue()).isTrue();
    }
}
