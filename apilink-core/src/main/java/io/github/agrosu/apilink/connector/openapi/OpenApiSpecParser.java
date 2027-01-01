package io.github.agrosu.apilink.connector.openapi;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.Locale;

import io.github.agrosu.apilink.config.ApiLinkProperties;
import org.snakeyaml.engine.v2.api.LoadSettings;
import org.springframework.core.io.Resource;
import org.springframework.core.io.ResourceLoader;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.dataformat.yaml.YAMLFactory;
import tools.jackson.dataformat.yaml.YAMLMapper;

final class OpenApiSpecParser {

	private static final HexFormat HEX = HexFormat.of();

	private final ResourceLoader resourceLoader;

	private final YAMLMapper yamlMapper;

	private final JsonMapper jsonMapper;

	OpenApiSpecParser(ResourceLoader resourceLoader) {
		this.resourceLoader = resourceLoader;
		YAMLFactory factory = YAMLFactory.builder()
			.loadSettings(LoadSettings.builder()
				.setCodePointLimit(OpenApiCatalogLoader.MAX_SPEC_CODE_POINTS)
				.setMaxAliasesForCollections(OpenApiCatalogLoader.MAX_YAML_ALIASES)
				.build())
			.build();
		this.yamlMapper = YAMLMapper.builder(factory).build();
		this.jsonMapper = JsonMapper.builder().build();
	}

	JsonMapper jsonMapper() {
		return jsonMapper;
	}

	byte[] loadAndVerifyPinnedSpecBytes(String serviceId, ApiLinkProperties.ServiceConfig service) {
		String specPath = service.specPath();
		if (specPath == null || specPath.isBlank()) {
			throw new IllegalStateException("Missing spec-path for service '" + serviceId + "'");
		}
		String lower = specPath.trim().toLowerCase(Locale.ROOT);
		if (!lower.startsWith("classpath:") && !lower.startsWith("file:")) {
			throw new IllegalStateException(
					"Remote or unsupported spec-path forbidden for service '" + serviceId + "': " + specPath);
		}

		Resource resource = resourceLoader.getResource(specPath.trim());
		if (!resource.exists()) {
			throw new IllegalStateException(
					"Pinned OpenAPI spec does not exist for service '" + serviceId + "': " + specPath);
		}

		byte[] bytes = readResourceBytes(resource, serviceId, specPath);
		String actualSha256 = sha256Hex(bytes);
		String expectedSha256 = service.specSha256() == null ? ""
				: service.specSha256().trim().toLowerCase(Locale.ROOT);
		if (!actualSha256.equals(expectedSha256)) {
			throw new IllegalStateException("SHA-256 mismatch for service '" + serviceId + "' spec '" + specPath
					+ "': expected=" + expectedSha256 + ", actual=" + actualSha256);
		}
		return bytes;
	}

	JsonNode parseOpenApiDocument(String serviceId, String specPath, byte[] specBytes) {
		JsonNode root;
		try {
			root = isJsonSpec(specPath, specBytes) ? jsonMapper.readTree(specBytes) : yamlMapper.readTree(specBytes);
		}
		catch (RuntimeException ex) {
			throw new IllegalStateException("Failed to parse OpenAPI 3.x YAML/JSON for service '" + serviceId + "'",
					ex);
		}
		if (root == null || !root.isObject()) {
			throw new IllegalStateException(
					"OpenAPI document for service '" + serviceId + "' must be a YAML/JSON object");
		}
		String version = extractString(root, "openapi");
		if (!version.startsWith("3.0.") && !version.startsWith("3.1.")) {
			throw new IllegalStateException("Unsupported OpenAPI version for service '" + serviceId
					+ "' (expected 3.0.x or 3.1.x, got '" + version + "')");
		}
		return root;
	}

	static boolean isJsonSpec(String specPath, byte[] specBytes) {
		if (specPath != null && specPath.trim().toLowerCase(Locale.ROOT).endsWith(".json")) {
			return true;
		}
		if (specBytes == null || specBytes.length == 0) {
			return false;
		}
		int i = skipUtf8Bom(specBytes);
		while (i < specBytes.length) {
			byte b = specBytes[i];
			if (b == ' ' || b == '\t' || b == '\r' || b == '\n') {
				i++;
				continue;
			}
			return b == '{';
		}
		return false;
	}

	static String sha256Hex(byte[] bytes) {
		try {
			return HEX.formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
		}
		catch (NoSuchAlgorithmException ex) {
			throw new IllegalStateException("SHA-256 unavailable", ex);
		}
	}

	static String extractString(JsonNode node, String field) {
		if (node == null || !node.has(field) || !node.get(field).isString()) {
			return "";
		}
		return node.get(field).asString().trim();
	}

	private static int skipUtf8Bom(byte[] specBytes) {
		boolean hasBom = specBytes.length >= 3 && (specBytes[0] & 0xFF) == 0xEF && (specBytes[1] & 0xFF) == 0xBB
				&& (specBytes[2] & 0xFF) == 0xBF;
		return hasBom ? 3 : 0;
	}

	private static byte[] readResourceBytes(Resource resource, String serviceId, String specPath) {
		try (InputStream in = resource.getInputStream()) {
			return readBoundedSpecBytes(in, serviceId, specPath);
		}
		catch (IOException ex) {
			throw new IllegalStateException("Failed to read OpenAPI spec for service '" + serviceId + "': " + specPath,
					ex);
		}
	}

	private static byte[] readBoundedSpecBytes(InputStream in, String serviceId, String specPath) throws IOException {
		ByteArrayOutputStream out = new ByteArrayOutputStream(8192);
		byte[] buf = new byte[8192];
		int total = 0;
		int read;
		while ((read = in.read(buf)) != -1) {
			if (read > OpenApiCatalogLoader.MAX_SPEC_CODE_POINTS - total) {
				throw new IllegalStateException("OpenAPI spec for service '" + serviceId + "' ('" + specPath
						+ "') exceeds maximum allowed size of " + OpenApiCatalogLoader.MAX_SPEC_CODE_POINTS + " bytes");
			}
			total += read;
			out.write(buf, 0, read);
		}
		return out.toByteArray();
	}

}
