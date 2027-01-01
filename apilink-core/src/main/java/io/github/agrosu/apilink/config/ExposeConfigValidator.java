package io.github.agrosu.apilink.config;

import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

import io.github.agrosu.apilink.gateway.ResponseProjector;

final class ExposeConfigValidator {

	private static final Pattern TOOL_ALIAS_PATTERN = Pattern.compile("^[a-zA-Z0-9_-]+$");

	private ExposeConfigValidator() {
	}

	static void validate(String prefix, String serviceId, ApiLinkProperties.ExposeConfig expose,
			List<String> violations) {
		if (expose == null || expose.operationIds().isEmpty()) {
			violations.add(prefix + ".expose.operation-ids must contain at least one operation selector");
			return;
		}
		ApiLinkConfigValidator.validateNonBlankList(prefix + ".expose.operation-ids", expose.operationIds(),
				violations);
		validateAliases(prefix, serviceId, expose.toolNameAliases(), violations);
		validateResponseProjections(prefix, expose.responseProjections(), violations);
	}

	private static void validateAliases(String prefix, String serviceId, List<ApiLinkProperties.ToolNameAlias> aliases,
			List<String> violations) {
		Set<String> seenSelectors = new HashSet<>();
		Set<String> seenAliases = new HashSet<>();
		for (int i = 0; i < aliases.size(); i++) {
			ApiLinkProperties.ToolNameAlias entry = aliases.get(i);
			String aliasPrefix = prefix + ".expose.tool-name-aliases[" + i + "]";
			if (entry == null) {
				violations.add(aliasPrefix + " must not be null");
				continue;
			}
			validateAliasSelector(aliasPrefix, entry.selector(), seenSelectors, violations);
			validateAliasValue(aliasPrefix, serviceId, entry.alias(), seenAliases, violations);
		}
	}

	private static void validateAliasSelector(String aliasPrefix, String selector, Set<String> seenSelectors,
			List<String> violations) {
		if (selector == null || selector.isBlank()) {
			violations.add(aliasPrefix + ".selector must not be blank");
			return;
		}
		String trimmed = selector.trim();
		if (!seenSelectors.add(trimmed)) {
			violations.add(aliasPrefix + ".selector '" + trimmed + "' is duplicated");
		}
	}

	private static void validateAliasValue(String aliasPrefix, String serviceId, String alias, Set<String> seenAliases,
			List<String> violations) {
		if (alias == null || alias.isBlank()) {
			violations.add(aliasPrefix + ".alias must not be blank");
			return;
		}
		String trimmedAlias = alias.trim();
		if (!TOOL_ALIAS_PATTERN.matcher(trimmedAlias).matches() || trimmedAlias.contains("__")) {
			violations
				.add(aliasPrefix + ".alias '" + trimmedAlias + "' must match [a-zA-Z0-9_-]+ and must not contain '__'");
		}
		else if (serviceId != null
				&& (serviceId.length() + 2 + trimmedAlias.length()) > ApiLinkConfigValidator.MAX_TOOL_NAME_LENGTH) {
			violations.add(aliasPrefix + ".alias '" + trimmedAlias + "' produces tool name '" + serviceId + "__"
					+ trimmedAlias + "' exceeding " + ApiLinkConfigValidator.MAX_TOOL_NAME_LENGTH + " chars");
		}
		if (!seenAliases.add(trimmedAlias)) {
			violations.add(aliasPrefix + ".alias '" + trimmedAlias + "' is duplicated");
		}
	}

	private static void validateResponseProjections(String prefix,
			Map<String, ApiLinkProperties.ResponseProjectionConfig> projections, List<String> violations) {
		for (Map.Entry<String, ApiLinkProperties.ResponseProjectionConfig> entry : projections.entrySet()) {
			String toolName = entry.getKey();
			ApiLinkProperties.ResponseProjectionConfig proj = entry.getValue();
			String projPrefix = prefix + ".expose.response-projections." + toolName;
			if (toolName == null || toolName.isBlank()) {
				violations.add(prefix + ".expose.response-projections contains a blank tool name key");
				continue;
			}
			if (proj == null) {
				violations.add(projPrefix + " must not be null");
				continue;
			}
			validateSingleProjection(projPrefix, proj, violations);
		}
	}

	private static void validateSingleProjection(String projPrefix, ApiLinkProperties.ResponseProjectionConfig proj,
			List<String> violations) {
		boolean hasInclude = !proj.includeFields().isEmpty();
		boolean hasExclude = !proj.excludeFields().isEmpty();
		if (hasInclude && hasExclude) {
			violations.add(projPrefix + " must not specify both include-fields and exclude-fields");
			return;
		}
		if (!hasInclude && !hasExclude) {
			violations.add(projPrefix + " must specify either non-empty include-fields or exclude-fields");
			return;
		}
		String listName = hasInclude ? "include-fields" : "exclude-fields";
		List<String> paths = hasInclude ? proj.includeFields() : proj.excludeFields();
		if (paths.size() > ResponseProjector.MAX_PATHS_PER_TOOL) {
			violations.add(projPrefix + "." + listName + " exceeds maximum of " + ResponseProjector.MAX_PATHS_PER_TOOL
					+ " paths");
		}
		for (int i = 0; i < paths.size(); i++) {
			String pathError = ResponseProjector.validatePathError(paths.get(i));
			if (pathError != null) {
				violations.add(projPrefix + "." + listName + "[" + i + "] " + pathError);
			}
		}
	}

}
