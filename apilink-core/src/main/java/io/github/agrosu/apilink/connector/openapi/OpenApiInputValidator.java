package io.github.agrosu.apilink.connector.openapi;

import io.github.agrosu.apilink.spi.ToolCall;

public interface OpenApiInputValidator {

	ValidatedCall validate(OpenApiOperationSpec operation, ToolCall call) throws OpenApiInputValidationException;

}
