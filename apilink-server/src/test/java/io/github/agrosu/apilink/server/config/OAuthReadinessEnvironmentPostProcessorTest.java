package io.github.agrosu.apilink.server.config;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.context.config.ConfigDataEnvironmentPostProcessor;
import org.springframework.mock.env.MockEnvironment;

class OAuthReadinessEnvironmentPostProcessorTest {

	private final OAuthReadinessEnvironmentPostProcessor processor = new OAuthReadinessEnvironmentPostProcessor();

	@Test
	void runsAfterConfigDataPostProcessor() {
		assertThat(processor.getOrder()).isEqualTo(ConfigDataEnvironmentPostProcessor.ORDER + 10);
	}

	@Test
	void skipsWhenOAuthDisabledAbsentOrUnparseable() {
		MockEnvironment absent = new MockEnvironment();
		processor.postProcessEnvironment(absent, new SpringApplication());
		assertThat(absent.getProperty("management.endpoint.health.group.readiness.include")).isNull();

		MockEnvironment disabled = new MockEnvironment().withProperty("apilink.oauth.enabled", "false");
		processor.postProcessEnvironment(disabled, new SpringApplication());
		assertThat(disabled.getProperty("management.endpoint.health.group.readiness.include")).isNull();

		MockEnvironment invalid = new MockEnvironment().withProperty("apilink.oauth.enabled", "not-a-boolean");
		processor.postProcessEnvironment(invalid, new SpringApplication());
		assertThat(invalid.getProperty("management.endpoint.health.group.readiness.include")).isNull();
	}

	@Test
	void appendsDbWithoutDuplicatingAndDefaultsWhenExistingListIsBlank() {
		MockEnvironment enabledDefault = new MockEnvironment().withProperty("apilink.oauth.enabled", "true")
			.withProperty("management.endpoint.health.group.readiness.include", " , ");
		processor.postProcessEnvironment(enabledDefault, new SpringApplication());
		assertThat(enabledDefault.getProperty("management.endpoint.health.group.readiness.include"))
			.isEqualTo("readinessState,db");

		MockEnvironment enabledWithDb = new MockEnvironment().withProperty("apilink.oauth.enabled", "true")
			.withProperty("management.endpoint.health.group.readiness.include", "readinessState, db, custom, custom");
		processor.postProcessEnvironment(enabledWithDb, new SpringApplication());
		assertThat(enabledWithDb.getProperty("management.endpoint.health.group.readiness.include"))
			.isEqualTo("readinessState,db,custom");
	}

}
