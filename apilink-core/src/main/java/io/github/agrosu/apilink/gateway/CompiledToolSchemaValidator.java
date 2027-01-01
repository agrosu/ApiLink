package io.github.agrosu.apilink.gateway;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

import com.networknt.schema.Error;
import com.networknt.schema.Schema;
import com.networknt.schema.SchemaRegistry;
import io.github.agrosu.apilink.connector.openapi.OpenApiConnector;
import io.github.agrosu.apilink.connector.openapi.OpenApiOperationSpec;
import io.github.agrosu.apilink.spi.ApiLinkException;
import io.github.agrosu.apilink.spi.ToolCall;
import org.springframework.stereotype.Component;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

@Component
public class CompiledToolSchemaValidator {

	private static final int MAX_VALIDATION_ERRORS_REPORTED = 3;

	private final OpenApiConnector openApiConnector;

	private final ObjectMapper objectMapper;

	private final Map<String, Schema> compiledSchemas;

	public CompiledToolSchemaValidator(OpenApiConnector openApiConnector, ObjectMapper objectMapper) {
		this.openApiConnector = Objects.requireNonNull(openApiConnector, "openApiConnector must not be null");
		this.objectMapper = Objects.requireNonNull(objectMapper, "objectMapper must not be null");
		this.compiledSchemas = compileActiveSchemas(this.openApiConnector, this.objectMapper);
	}

	public Optional<OpenApiOperationSpec> findOperation(String toolName) {
		return openApiConnector.findOperation(toolName);
	}

	public Optional<InvocationResult.Denied> validate(ToolCall call, OpenApiOperationSpec spec) {
		Schema schema = compiledSchemas.get(spec.toolName());
		if (schema != null) {
			JsonNode argsNode = objectMapper.valueToTree(call.arguments());
			List<Error> validationErrors = schema.validate(argsNode);
			if (!validationErrors.isEmpty()) {
				String summary = formatValidationErrors(validationErrors);
				return Optional.of(new InvocationResult.Denied(ApiLinkException.ErrorCode.INVALID_ARGUMENTS,
						"Invalid tool arguments: " + summary, false, null));
			}
		}
		try {
			openApiConnector.validateCallInputs(call);
			return Optional.empty();
		}
		catch (ApiLinkException ex) {
			return Optional.of(InvocationResult.Denied.fromException(ex));
		}
	}

	private static Map<String, Schema> compileActiveSchemas(OpenApiConnector connector, ObjectMapper mapper) {
		SchemaRegistry schemaRegistry = SchemaRegistry.withDialect(ToolInvocationPipeline.SCHEMA_DIALECT);
		Map<String, Schema> schemas = new LinkedHashMap<>();
		for (String toolName : connector.activeToolNames()) {
			OpenApiOperationSpec op = connector.findOperation(toolName).orElseThrow();
			JsonNode schemaNode = mapper.valueToTree(op.validationJsonSchema());
			schemas.put(toolName, schemaRegistry.getSchema(schemaNode));
		}
		return Collections.unmodifiableMap(schemas);
	}

	private static String formatValidationErrors(List<Error> errors) {
		StringBuilder sb = new StringBuilder();
		int limit = Math.min(errors.size(), MAX_VALIDATION_ERRORS_REPORTED);
		for (int i = 0; i < limit; i++) {
			if (i > 0) {
				sb.append("; ");
			}
			sb.append(errors.get(i).getMessage());
		}
		String result = sb.toString();
		int maxChars = UpstreamErrorSanitizer.MAX_ERROR_SUMMARY_CHARS;
		return result.length() > maxChars ? result.substring(0, maxChars - 3) + "..." : result;
	}

}
