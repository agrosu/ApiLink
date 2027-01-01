package io.github.agrosu.apilink.server.local;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import org.junit.jupiter.api.Test;
import org.springframework.context.annotation.ConditionContext;
import org.springframework.core.type.AnnotatedTypeMetadata;
import org.springframework.mock.env.MockEnvironment;

class LocalOnlyProfileConditionTest {

	private final LocalOnlyProfileCondition condition = new LocalOnlyProfileCondition();

	@Test
	void matchesOnlyWhenLocalIsActiveAndProdIsInactive() {
		assertThat(matchesWithProfiles()).isFalse();
		assertThat(matchesWithProfiles("prod")).isFalse();
		assertThat(matchesWithProfiles("local", "prod")).isFalse();
		assertThat(matchesWithProfiles("local")).isTrue();
		assertThat(matchesWithProfiles("local", "dev")).isTrue();
	}

	private boolean matchesWithProfiles(String... profiles) {
		MockEnvironment env = new MockEnvironment();
		env.setActiveProfiles(profiles);
		ConditionContext context = mock(ConditionContext.class);
		when(context.getEnvironment()).thenReturn(env);
		return condition.matches(context, mock(AnnotatedTypeMetadata.class));
	}

}
