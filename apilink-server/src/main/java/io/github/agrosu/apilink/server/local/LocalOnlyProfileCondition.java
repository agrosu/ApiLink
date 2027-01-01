package io.github.agrosu.apilink.server.local;

import org.springframework.context.annotation.Condition;
import org.springframework.context.annotation.ConditionContext;
import org.springframework.core.env.Profiles;
import org.springframework.core.type.AnnotatedTypeMetadata;

final class LocalOnlyProfileCondition implements Condition {

	private static final Profiles LOCAL = Profiles.of("local");

	private static final Profiles PROD = Profiles.of("prod");

	@Override
	public boolean matches(ConditionContext context, AnnotatedTypeMetadata metadata) {
		return context.getEnvironment().acceptsProfiles(LOCAL) && !context.getEnvironment().acceptsProfiles(PROD);
	}

}
