package io.github.agrosu.apilink.config;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

class ApiLinkCoreConfigurationTest {

	@Test
	void registersAndBindsApiLinkPropertiesWithoutComponentScanningOrExtraBeans() {
		new ApplicationContextRunner().withUserConfiguration(ApiLinkCoreConfiguration.class)
			.withPropertyValues("apilink.schema-version=1")
			.run(context -> {
				assertThat(context).hasNotFailed();
				assertThat(context).hasSingleBean(ApiLinkProperties.class);
				assertThat(context.getBean(ApiLinkProperties.class).schemaVersion()).isEqualTo(1);
			});
	}

}
