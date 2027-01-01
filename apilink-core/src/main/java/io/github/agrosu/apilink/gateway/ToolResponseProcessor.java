package io.github.agrosu.apilink.gateway;

import java.nio.charset.StandardCharsets;
import java.util.Objects;

import io.github.agrosu.apilink.config.ApiLinkProperties;
import io.github.agrosu.apilink.spi.ApiLinkException;
import org.springframework.stereotype.Component;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

@Component
public class ToolResponseProcessor {

	private final ApiLinkProperties properties;

	private final ResponseProjector responseProjector;

	private final JsonTruncator jsonTruncator;

	private final PiiRedactor piiRedactor;

	private final ObjectMapper objectMapper;

	private final UpstreamErrorSanitizer errorSanitizer;

	public ToolResponseProcessor(ApiLinkProperties properties, ResponseProjector responseProjector,
			JsonTruncator jsonTruncator, PiiRedactor piiRedactor, ObjectMapper objectMapper) {
		this.properties = Objects.requireNonNull(properties, "properties must not be null");
		this.responseProjector = Objects.requireNonNull(responseProjector, "responseProjector must not be null");
		this.jsonTruncator = Objects.requireNonNull(jsonTruncator, "jsonTruncator must not be null");
		this.piiRedactor = Objects.requireNonNull(piiRedactor, "piiRedactor must not be null");
		this.objectMapper = Objects.requireNonNull(objectMapper, "objectMapper must not be null");
		this.errorSanitizer = new UpstreamErrorSanitizer(this.piiRedactor, this.objectMapper);
	}

	public Processed2xxOutcome process2xx(String serviceId, String toolName, int status, byte[] rawBody) {
		if (status == 204 || isEffectivelyEmpty(rawBody)) {
			String emptyJson = "{\"status\":" + status + ",\"empty\":true}";
			int responseBytes = emptyJson.getBytes(StandardCharsets.UTF_8).length;
			return new Processed2xxOutcome.Completed(emptyJson, false, 0, false, responseBytes);
		}

		JsonNode parsed = parseJsonBody(rawBody);
		if (parsed == null) {
			return new Processed2xxOutcome.Denied(new InvocationResult.Denied(ApiLinkException.ErrorCode.UPSTREAM_ERROR,
					"Upstream returned non-JSON or malformed JSON body", false, null));
		}
		if (parsed.isMissingNode()) {
			return new Processed2xxOutcome.Denied(new InvocationResult.Denied(ApiLinkException.ErrorCode.UPSTREAM_ERROR,
					"Upstream returned empty or unreadable JSON body", false, null));
		}

		return applySecurityStages(serviceId, toolName, parsed);
	}

	public String buildSanitizedErrorSummary(String serviceId, int status, byte[] rawBody) {
		return errorSanitizer.buildSanitizedSummary(serviceId, status, rawBody);
	}

	private JsonNode parseJsonBody(byte[] rawBody) {
		try {
			JsonNode parsed = objectMapper.readTree(rawBody);
			return parsed == null ? objectMapper.missingNode() : parsed;
		}
		catch (RuntimeException ex) {
			return null;
		}
	}

	private Processed2xxOutcome applySecurityStages(String serviceId, String toolName, JsonNode parsed) {
		int maxReturnBytes = effectiveMaxReturnBytes(serviceId);
		try {
			ResponseProjector.ProjectionResult projection = responseProjector.project(toolName, parsed);
			JsonTruncator.TruncationOutcome truncation = jsonTruncator.truncate(projection.node(), maxReturnBytes);
			String sourceField = truncation.truncated() ? truncation.sourceField() : null;
			PiiRedactor.RedactionResult redaction = piiRedactor.redact(serviceId, truncation.node(), sourceField);
			JsonTruncator.FinalBudgetResult finalBudget = jsonTruncator.enforceFinalBudgetWithStatus(redaction.node(),
					truncation.truncated(), maxReturnBytes);

			String finalJson = finalBudget.json();
			int finalBytes = finalJson.getBytes(StandardCharsets.UTF_8).length;
			return new Processed2xxOutcome.Completed(finalJson, finalBudget.truncated(), redaction.redactionCount(),
					projection.projected(), finalBytes);
		}
		catch (ApiLinkException ex) {
			return new Processed2xxOutcome.Denied(InvocationResult.Denied.fromException(ex));
		}
		catch (RuntimeException ex) {
			return new Processed2xxOutcome.Denied(
					new InvocationResult.Denied(ApiLinkException.ErrorCode.REDACTION_FAILED,
							"Response processing failed closed during redaction", false, null));
		}
	}

	private int effectiveMaxReturnBytes(String serviceId) {
		ApiLinkProperties.ServiceConfig serviceConfig = properties.services().get(serviceId);
		if (serviceConfig != null) {
			return serviceConfig.effectiveMaxResponseReturnBytes(properties.defaults());
		}
		return properties.defaults().maxResponseReturnBytes();
	}

	private static boolean isEffectivelyEmpty(byte[] bytes) {
		if (bytes == null || bytes.length == 0) {
			return true;
		}
		for (byte b : bytes) {
			if (!Character.isWhitespace(b)) {
				return false;
			}
		}
		return true;
	}

	public sealed interface Processed2xxOutcome permits Processed2xxOutcome.Completed, Processed2xxOutcome.Denied {

		record Completed(String jsonBody, boolean truncated, int redactionCount, boolean projected,
				int responseBytes) implements Processed2xxOutcome {
		}

		record Denied(InvocationResult.Denied denied) implements Processed2xxOutcome {
		}

	}

}
