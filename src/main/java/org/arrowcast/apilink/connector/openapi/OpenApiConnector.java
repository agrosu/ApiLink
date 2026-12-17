package org.arrowcast.apilink.connector.openapi;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.OptionalLong;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.arrowcast.apilink.config.ApiLinkProperties;
import org.arrowcast.apilink.http.BoundedStreamReader;
import org.arrowcast.apilink.http.OutboundHeaderPolicy;
import org.arrowcast.apilink.http.SharedHttpClientConfig;
import org.arrowcast.apilink.oauth.OAuth2TokenClient;
import org.arrowcast.apilink.spi.ApiLinkException;
import org.arrowcast.apilink.spi.CredentialProvider;
import org.arrowcast.apilink.spi.ToolCall;
import org.arrowcast.apilink.spi.ToolDefinition;
import org.arrowcast.apilink.spi.ToolExecutionOutput;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.util.MultiValueMap;
import org.springframework.web.client.RestClient;
import org.springframework.web.util.UriUtils;
import tools.jackson.databind.ObjectMapper;

/**
 * Runtime OpenAPI 3.x tool catalog and HTTP executor building RFC 3986-encoded URLs
 * strictly against configured {@code base-url}, enforcing path/query injection and
 * forbidden/hop-by-hop header rejections, and streaming responses through
 * {@link BoundedStreamReader}.
 */
@Component
public class OpenApiConnector {

    public static final int MAX_TARGET_URI_BYTES = 8_192;
    public static final String DEFAULT_ACCEPT_HEADER = MediaType.APPLICATION_JSON_VALUE;
    public static final String DEFAULT_USER_AGENT = "ApiLink/0.2";

    private static final Pattern PATH_PLACEHOLDER = Pattern.compile("\\{([^}]+)}");

    private final ApiLinkProperties properties;
    private final Map<String, OpenApiOperationSpec> operationsByToolName;
    private final SharedHttpClientConfig.ServiceRestClients serviceRestClients;
    private final BoundedStreamReader boundedStreamReader;
    private final ObjectMapper objectMapper;
    private final Clock clock;

    @Autowired
    public OpenApiConnector(
            ApiLinkProperties properties,
            OpenApiCatalogLoader catalogLoader,
            SharedHttpClientConfig.ServiceRestClients serviceRestClients,
            BoundedStreamReader boundedStreamReader,
            ObjectMapper objectMapper
    ) {
        this(
                properties,
                catalogLoader.loadAll(),
                serviceRestClients,
                boundedStreamReader,
                objectMapper,
                Clock.systemUTC()
        );
    }

    public OpenApiConnector(
            ApiLinkProperties properties,
            Map<String, OpenApiOperationSpec> operationsByToolName,
            SharedHttpClientConfig.ServiceRestClients serviceRestClients,
            BoundedStreamReader boundedStreamReader,
            ObjectMapper objectMapper,
            Clock clock
    ) {
        this.properties = Objects.requireNonNull(properties, "properties must not be null");
        this.operationsByToolName = Map.copyOf(
                Objects.requireNonNull(operationsByToolName, "operationsByToolName must not be null"));
        this.serviceRestClients = Objects.requireNonNull(serviceRestClients, "serviceRestClients must not be null");
        this.boundedStreamReader = Objects.requireNonNull(boundedStreamReader, "boundedStreamReader must not be null");
        this.objectMapper = Objects.requireNonNull(objectMapper, "objectMapper must not be null");
        this.clock = Objects.requireNonNull(clock, "clock must not be null");
    }

    public List<ToolDefinition> listTools() {
        return operationsByToolName.values().stream()
                .map(OpenApiOperationSpec::toToolDefinition)
                .toList();
    }

    public Optional<OpenApiOperationSpec> findOperation(String toolName) {
        if (toolName == null || toolName.isBlank()) {
            return Optional.empty();
        }
        return Optional.ofNullable(operationsByToolName.get(toolName));
    }

    public List<OpenApiOperationSpec> listOperationsForService(String serviceId) {
        if (serviceId == null || serviceId.isBlank()) {
            return List.of();
        }
        return operationsByToolName.values().stream()
                .filter(op -> serviceId.equals(op.serviceId()))
                .sorted(Comparator.comparing(OpenApiOperationSpec::toolName))
                .toList();
    }

    public Set<String> activeToolNames() {
        return operationsByToolName.keySet();
    }

    /**
     * Validates path/query injection rules and forbidden/hop-by-hop outbound headers prior to
     * rate-limit consumption, pre-call write auditing, and credential resolution.
     */
    public void validateCallInputs(ToolCall call) {
        Objects.requireNonNull(call, "call must not be null");
        OpenApiOperationSpec spec = operationsByToolName.get(call.toolName());
        if (spec == null) {
            throw ApiLinkException.invalidArguments("Unknown or disabled tool: " + call.toolName());
        }
        ApiLinkProperties.ServiceConfig serviceConfig = properties.services().get(spec.serviceId());
        if (serviceConfig == null) {
            throw new IllegalStateException("Service configuration missing for: " + spec.serviceId());
        }

        Map<String, Object> args = call.arguments();
        Map<String, Object> pathParams = extractSectionMap(args, "path");
        Map<String, Object> queryParams = extractSectionMap(args, "query");
        Map<String, Object> headerParams = extractSectionMap(args, "headers");

        buildTargetUri(serviceConfig.baseUrl(), spec, pathParams, queryParams);
        validateAndExtractHeaders(headerParams, serviceConfig, null);
        Object bodyArg = args.get("body");
        if ("application/x-www-form-urlencoded".equals(spec.requestBodyContentType()) && bodyArg != null) {
            toFormBody(bodyArg);
        }
    }

    public ToolExecutionOutput execute(ToolCall call, CredentialProvider.ResolvedCredential credential) {
        Objects.requireNonNull(call, "call must not be null");
        Objects.requireNonNull(credential, "credential must not be null");

        OpenApiOperationSpec spec = operationsByToolName.get(call.toolName());
        if (spec == null) {
            throw ApiLinkException.invalidArguments("Unknown or disabled tool: " + call.toolName());
        }
        ApiLinkProperties.ServiceConfig serviceConfig = properties.services().get(spec.serviceId());
        if (serviceConfig == null) {
            throw new IllegalStateException("Service configuration missing for: " + spec.serviceId());
        }

        Map<String, Object> args = call.arguments();
        Map<String, Object> pathParams = extractSectionMap(args, "path");
        Map<String, Object> queryParams = extractSectionMap(args, "query");
        Map<String, Object> headerParams = extractSectionMap(args, "headers");
        Object bodyArg = args.get("body");

        URI targetUri = buildTargetUri(serviceConfig.baseUrl(), spec, pathParams, queryParams);
        Map<String, String> validatedHeaders = validateAndExtractHeaders(headerParams, serviceConfig, credential);

        RestClient client = serviceRestClients.openApiClient(spec.serviceId());
        RestClient.RequestBodySpec requestSpec = client
                .method(HttpMethod.valueOf(spec.httpMethod()))
                .uri(targetUri);

        for (Map.Entry<String, String> header : validatedHeaders.entrySet()) {
            requestSpec = requestSpec.header(header.getKey(), header.getValue());
        }
        // Apply resolved credential last so it is never overridable
        requestSpec = requestSpec.header(credential.headerName(), credential.headerValue());

        if (spec.requestBodyContentType() != null && bodyArg != null) {
            if ("application/json".equals(spec.requestBodyContentType())
                    || OpenApiCatalogLoader.isStructuredJsonMediaType(spec.requestBodyContentType())) {
                byte[] jsonBytes = objectMapper.writeValueAsBytes(bodyArg);
                requestSpec = requestSpec
                        .contentType(MediaType.parseMediaType(spec.requestBodyContentType()))
                        .body(jsonBytes);
            } else if ("application/x-www-form-urlencoded".equals(spec.requestBodyContentType())) {
                MultiValueMap<String, String> formBody = toFormBody(bodyArg);
                requestSpec = requestSpec
                        .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                        .body(formBody);
            } else {
                throw ApiLinkException.invalidArguments(
                        "Unsupported requestBody content type: " + spec.requestBodyContentType());
            }
        }

        int maxReadBytes = properties.defaults().maxResponseReadBytes();
        return requestSpec.exchange((req, res) -> {
            int status = res.getStatusCode().value();
            HttpHeaders responseHeaders = res.getHeaders();
            String contentType = responseHeaders.getFirst(HttpHeaders.CONTENT_TYPE);
            String upstreamRequestId = firstNonBlank(
                    responseHeaders.getFirst("X-Request-Id"),
                    responseHeaders.getFirst("X-Correlation-Id"),
                    responseHeaders.getFirst("X-Transaction-Id")
            );
            OptionalLong retryAfterSeconds = resolveUpstreamRetryAfter(responseHeaders, clock);

            byte[] rawBody = ("HEAD".equals(spec.httpMethod()) || status == 204 || status == 304)
                    ? new byte[0]
                    : boundedStreamReader.read(res.getBody(), responseHeaders.getContentLength(), maxReadBytes);
            return new ToolExecutionOutput(status, rawBody, contentType, upstreamRequestId, retryAfterSeconds);
        });
    }

    private static OptionalLong resolveUpstreamRetryAfter(HttpHeaders responseHeaders, Clock clock) {
        OptionalLong fromRetryAfter = OAuth2TokenClient.tryParseRetryAfterSeconds(
                responseHeaders.getFirst(HttpHeaders.RETRY_AFTER), clock);
        if (fromRetryAfter.isPresent()) {
            return fromRetryAfter;
        }
        String resetHeader = firstNonBlank(
                responseHeaders.getFirst("X-Rate-Limit-Reset"),
                responseHeaders.getFirst("X-RateLimit-Reset")
        );
        return OAuth2TokenClient.tryParseEpochResetSeconds(resetHeader, clock);
    }

    private static URI buildTargetUri(
            String baseUrl,
            OpenApiOperationSpec spec,
            Map<String, Object> pathParams,
            Map<String, Object> queryParams
    ) {
        String pathTemplate = spec.pathTemplate();
        if (baseUrl == null || baseUrl.isBlank()) {
            throw ApiLinkException.invalidArguments("Service base-url must not be blank");
        }
        String trimmedBase = baseUrl.trim();
        URI parsedBase;
        try {
            parsedBase = URI.create(trimmedBase);
        } catch (IllegalArgumentException ex) {
            throw ApiLinkException.invalidArguments("Invalid service base-url");
        }
        if (parsedBase.getRawQuery() != null || parsedBase.getRawFragment() != null) {
            throw ApiLinkException.invalidArguments(
                    "Service base-url must not contain query parameters or fragments");
        }
        String normalizedBase = trimmedBase.endsWith("/")
                ? trimmedBase.substring(0, trimmedBase.length() - 1)
                : trimmedBase;
        String normalizedTemplate = pathTemplate.startsWith("/") ? pathTemplate : "/" + pathTemplate;

        Matcher matcher = PATH_PLACEHOLDER.matcher(normalizedTemplate);
        StringBuilder resolvedPath = new StringBuilder();
        while (matcher.find()) {
            String paramName = matcher.group(1);
            Object rawVal = pathParams.get(paramName);
            if (rawVal == null) {
                throw ApiLinkException.invalidArguments("Missing required path parameter: " + paramName);
            }
            String stringVal = stringifyScalar(rawVal, "path." + paramName);
            validatePathSegment(stringVal, "path." + paramName);
            String encoded = UriUtils.encodePathSegment(stringVal, StandardCharsets.UTF_8);
            matcher.appendReplacement(resolvedPath, Matcher.quoteReplacement(encoded));
        }
        matcher.appendTail(resolvedPath);

        if (resolvedPath.indexOf("{") >= 0 || resolvedPath.indexOf("}") >= 0) {
            throw ApiLinkException.invalidArguments("Unresolved path template placeholder in: " + pathTemplate);
        }

        StringBuilder fullUrl = new StringBuilder(normalizedBase).append(resolvedPath);
        if (!queryParams.isEmpty()) {
            Map<String, OpenApiParameterSpec> querySpecs = new LinkedHashMap<>();
            for (OpenApiParameterSpec param : spec.parameters()) {
                if ("query".equals(param.location())) {
                    querySpecs.put(param.name(), param);
                }
            }
            List<String> encodedPairs = new ArrayList<>();
            for (Map.Entry<String, Object> entry : queryParams.entrySet()) {
                String key = entry.getKey();
                Object rawVal = entry.getValue();
                if (rawVal == null) {
                    continue;
                }
                if (rawVal instanceof List<?> listVal) {
                    OpenApiParameterSpec paramSpec = querySpecs.get(key);
                    boolean explode = paramSpec == null || paramSpec.explode();
                    if (explode) {
                        for (Object item : listVal) {
                            if (item == null) {
                                continue;
                            }
                            String s = stringifyScalar(item, "query." + key);
                            validateQueryValue(s, "query." + key);
                            encodedPairs.add(encodeQueryPair(key, s));
                        }
                    } else {
                        List<String> encodedItems = new ArrayList<>();
                        for (Object item : listVal) {
                            if (item == null) {
                                continue;
                            }
                            String s = stringifyScalar(item, "query." + key);
                            validateQueryValue(s, "query." + key);
                            encodedItems.add(encodeQueryComponent(s));
                        }
                        if (!encodedItems.isEmpty()) {
                            encodedPairs.add(encodeQueryComponent(key) + "=" + String.join(",", encodedItems));
                        }
                    }
                } else {
                    String s = stringifyScalar(rawVal, "query." + key);
                    validateQueryValue(s, "query." + key);
                    encodedPairs.add(encodeQueryPair(key, s));
                }
            }
            if (!encodedPairs.isEmpty()) {
                fullUrl.append('?').append(String.join("&", encodedPairs));
            }
        }

        String urlString = fullUrl.toString();
        if (urlString.getBytes(StandardCharsets.UTF_8).length > MAX_TARGET_URI_BYTES) {
            throw ApiLinkException.invalidArguments(
                    "Resolved target URI exceeds maximum allowed length of " + MAX_TARGET_URI_BYTES + " bytes");
        }

        try {
            return URI.create(urlString);
        } catch (IllegalArgumentException ex) {
            throw ApiLinkException.invalidArguments("Resolved target URI is invalid");
        }
    }

    private static Map<String, String> validateAndExtractHeaders(
            Map<String, Object> headerParams,
            ApiLinkProperties.ServiceConfig serviceConfig,
            CredentialProvider.ResolvedCredential credential
    ) {
        String configuredStaticHeader = (serviceConfig.auth() != null && serviceConfig.auth().isStaticHeader()
                && serviceConfig.auth().headerName() != null)
                ? serviceConfig.auth().headerName().toLowerCase(Locale.ROOT)
                : "";
        String credentialHeaderLower = (credential != null && credential.headerName() != null)
                ? credential.headerName().toLowerCase(Locale.ROOT)
                : "";

        Map<String, String> result = new LinkedHashMap<>();
        Map<String, String> lowerToKey = new LinkedHashMap<>();

        // 1. Safe built-in defaults
        putCaseInsensitiveHeader(result, lowerToKey, HttpHeaders.ACCEPT, DEFAULT_ACCEPT_HEADER);
        putCaseInsensitiveHeader(result, lowerToKey, HttpHeaders.USER_AGENT, DEFAULT_USER_AGENT);

        // 2. Service-configured static default-headers (case-insensitively deduplicated)
        Set<String> lockedDefaultHeadersLower = new java.util.HashSet<>();
        for (Map.Entry<String, String> entry : serviceConfig.defaultHeaders().entrySet()) {
            String name = entry.getKey();
            String val = entry.getValue();
            if (!OutboundHeaderPolicy.isValidHeaderName(name)) {
                throw ApiLinkException.invalidArguments("Invalid configured default header name: " + name);
            }
            String lower = name.toLowerCase(Locale.ROOT);
            if (OutboundHeaderPolicy.isForbiddenHeaderName(name)
                    || lower.equals(configuredStaticHeader)
                    || lower.equals(credentialHeaderLower)) {
                throw ApiLinkException.invalidArguments("Forbidden configured default header: " + name);
            }
            if (val == null || OutboundHeaderPolicy.containsIllegalHeaderValueChar(val)) {
                throw ApiLinkException.invalidArguments(
                        "Configured default header value contains illegal control characters: " + name);
            }
            putCaseInsensitiveHeader(result, lowerToKey, name, val);
            lockedDefaultHeadersLower.add(lower);
        }

        // 3. Runtime per-call operation headers (cannot override forbidden, auth, or service default-headers)
        for (Map.Entry<String, Object> entry : headerParams.entrySet()) {
            String name = entry.getKey();
            Object rawVal = entry.getValue();
            if (rawVal == null) {
                continue;
            }
            if (!OutboundHeaderPolicy.isValidHeaderName(name)) {
                throw ApiLinkException.invalidArguments("Invalid header name: " + name);
            }
            String lower = name.toLowerCase(Locale.ROOT);
            if (OutboundHeaderPolicy.isForbiddenHeaderName(name)
                    || lower.equals(configuredStaticHeader)
                    || lower.equals(credentialHeaderLower)) {
                throw ApiLinkException.invalidArguments("Forbidden outbound header: " + name);
            }
            if (lockedDefaultHeadersLower.contains(lower)) {
                throw ApiLinkException.invalidArguments(
                        "Runtime caller cannot override configured service default header: " + name);
            }
            String val = stringifyScalar(rawVal, "headers." + name);
            if (OutboundHeaderPolicy.containsIllegalHeaderValueChar(val)) {
                throw ApiLinkException.invalidArguments("Header value contains illegal control characters: " + name);
            }
            putCaseInsensitiveHeader(result, lowerToKey, name, val);
        }
        return result;
    }

    private static void putCaseInsensitiveHeader(
            Map<String, String> headers,
            Map<String, String> lowerToKey,
            String name,
            String value
    ) {
        String lower = name.toLowerCase(Locale.ROOT);
        String previousKey = lowerToKey.put(lower, name);
        if (previousKey != null && !previousKey.equals(name)) {
            headers.remove(previousKey);
        }
        headers.put(name, value);
    }

    private static void validatePathSegment(String value, String fieldName) {
        if (value.isEmpty() || ".".equals(value)) {
            throw ApiLinkException.invalidArguments(
                    "Disallowed empty or dot path segment in " + fieldName);
        }
        if (containsAsciiControlChar(value)) {
            throw ApiLinkException.invalidArguments("Illegal control character in " + fieldName);
        }
        String lower = value.toLowerCase(Locale.ROOT);
        if (lower.contains("..")
                || lower.contains("/")
                || lower.contains("\\")
                || lower.contains("%2f")
                || lower.contains("%2e")
                || lower.contains("%5c")
                || lower.contains("%00")
                || lower.contains("#")
                || lower.contains("?")
                || lower.contains("@")) {
            throw ApiLinkException.invalidArguments(
                    "Disallowed path delimiter or traversal sequence in " + fieldName);
        }
    }

    private static boolean containsAsciiControlChar(String value) {
        for (int i = 0; i < value.length(); i++) {
            char ch = value.charAt(i);
            if (ch <= 0x1F || ch == 0x7F) {
                return true;
            }
        }
        return false;
    }

    private static void validateQueryValue(String value, String fieldName) {
        if (value.indexOf('\r') >= 0 || value.indexOf('\n') >= 0 || value.indexOf('\0') >= 0) {
            throw ApiLinkException.invalidArguments("Illegal control character in " + fieldName);
        }
        if (value.toLowerCase(Locale.ROOT).contains("%00")) {
            throw ApiLinkException.invalidArguments("Disallowed encoded null byte in " + fieldName);
        }
    }

    private static String encodeQueryPair(String key, String value) {
        return encodeQueryComponent(key) + "=" + encodeQueryComponent(value);
    }

    private static String encodeQueryComponent(String input) {
        byte[] bytes = input.getBytes(StandardCharsets.UTF_8);
        StringBuilder sb = new StringBuilder(bytes.length);
        for (byte b : bytes) {
            int c = b & 0xFF;
            if ((c >= 'A' && c <= 'Z')
                    || (c >= 'a' && c <= 'z')
                    || (c >= '0' && c <= '9')
                    || c == '-' || c == '.' || c == '_' || c == '~') {
                sb.append((char) c);
            } else {
                sb.append('%');
                sb.append(Character.toUpperCase(Character.forDigit((c >> 4) & 0xF, 16)));
                sb.append(Character.toUpperCase(Character.forDigit(c & 0xF, 16)));
            }
        }
        return sb.toString();
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> extractSectionMap(Map<String, Object> args, String section) {
        Object value = args.get(section);
        if (value == null) {
            return Map.of();
        }
        if (value instanceof Map<?, ?> map) {
            return (Map<String, Object>) map;
        }
        throw ApiLinkException.invalidArguments("Argument section '" + section + "' must be an object");
    }

    private static MultiValueMap<String, String> toFormBody(Object bodyArg) {
        if (!(bodyArg instanceof Map<?, ?> map)) {
            throw ApiLinkException.invalidArguments(
                    "Request body for application/x-www-form-urlencoded must be an object");
        }
        MultiValueMap<String, String> form = new LinkedMultiValueMap<>();
        for (Map.Entry<?, ?> entry : map.entrySet()) {
            String key = String.valueOf(entry.getKey());
            Object val = entry.getValue();
            if (val == null) {
                continue;
            }
            if (val instanceof List<?> list) {
                for (Object item : list) {
                    if (item != null) {
                        form.add(key, stringifyScalar(item, "body." + key));
                    }
                }
            } else {
                form.add(key, stringifyScalar(val, "body." + key));
            }
        }
        return form;
    }

    private static String stringifyScalar(Object value, String fieldName) {
        if (value instanceof Map<?, ?> || value instanceof List<?>) {
            throw ApiLinkException.invalidArguments("Expected scalar value for " + fieldName);
        }
        return String.valueOf(value);
    }

    private static String firstNonBlank(String... candidates) {
        for (String candidate : candidates) {
            if (candidate != null && !candidate.isBlank()) {
                return candidate;
            }
        }
        return "";
    }
}
