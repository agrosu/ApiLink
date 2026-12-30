package io.github.agrosu.apilink.connector.openapi;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import com.networknt.schema.Error;
import com.networknt.schema.Schema;
import com.networknt.schema.SchemaRegistry;
import com.networknt.schema.dialect.Dialect;
import com.networknt.schema.dialect.Dialects;
import com.networknt.schema.keyword.NonValidationKeyword;
import io.github.agrosu.apilink.spi.ToolCall;
import org.springframework.stereotype.Component;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

@Component
public class DefaultOpenApiInputValidator implements OpenApiInputValidator {

	public static final Dialect SCHEMA_DIALECT = Dialect.builder(Dialects.getDraft202012())
		.keyword(new NonValidationKeyword("discriminator"))
		.build();

	private final ObjectMapper objectMapper;

	public DefaultOpenApiInputValidator(ObjectMapper objectMapper) {
		this.objectMapper = objectMapper;
	}

	@Override
	public ValidatedCall validate(OpenApiOperationSpec operation, ToolCall call)
			throws OpenApiInputValidationException {
		if (!operation.serviceId().equals(call.serviceId()) || !operation.toolName().equals(call.toolName())) {
			throw new OpenApiInputValidationException(
					Map.of("$", List.of("Call does not match the compiled operation")));
		}
		JsonNode argsNode = objectMapper.valueToTree(call.arguments());
		SchemaRegistry registry = SchemaRegistry.withDialect(SCHEMA_DIALECT);
		Schema schema = registry.getSchema(objectMapper.valueToTree(operation.validationJsonSchema()));
		List<Error> errors = schema.validate(argsNode);
		if (!errors.isEmpty()) {
			Map<String, List<String>> violations = new LinkedHashMap<>();
			for (Error error : errors) {
				String field = error.getInstanceLocation() == null ? "$" : error.getInstanceLocation().toString();
				violations.computeIfAbsent(field, ignored -> new ArrayList<>()).add(error.getMessage());
			}
			throw new OpenApiInputValidationException(violations);
		}

		Map<String, Object> arguments = call.arguments();
		Map<String, String> pathParams = sectionStrings(arguments, "path");
		Map<String, List<String>> queryParams = sectionQueryLists(arguments, "query");
		Map<String, String> headers = sectionStrings(arguments, "headers");

		byte[] bodyBytes = new byte[0];
		String bodyContentType = null;
		if (operation.requestBodyContentType() != null && arguments.containsKey("body")) {
			bodyContentType = operation.requestBodyContentType();
			bodyBytes = OpenApiRequestBodyEncoder.encode(bodyContentType, arguments.get("body"), objectMapper);
		}

		return new ValidatedCall(call.serviceId(), operation.invocationIdentity(), operation.toolName(), pathParams,
				queryParams, headers, bodyBytes, bodyContentType, call.context(), operation);
	}

	private static Map<String, String> sectionStrings(Map<String, Object> arguments, String section) {
		Map<String, String> result = new LinkedHashMap<>();
		Object value = arguments.get(section);
		if (value instanceof Map<?, ?> map) {
			map.forEach((key, item) -> result.put(String.valueOf(key), String.valueOf(item)));
		}
		return result;
	}

	private static Map<String, List<String>> sectionQueryLists(Map<String, Object> arguments, String section) {
		Map<String, List<String>> result = new LinkedHashMap<>();
		Object value = arguments.get(section);
		if (value instanceof Map<?, ?> map) {
			map.forEach((key, item) -> {
				if (item instanceof Iterable<?> iterable) {
					List<String> values = new ArrayList<>();
					iterable.forEach(entry -> values.add(String.valueOf(entry)));
					result.put(String.valueOf(key), List.copyOf(values));
				}
				else {
					result.put(String.valueOf(key), List.of(String.valueOf(item)));
				}
			});
		}
		return result;
	}

}
