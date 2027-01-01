package io.github.agrosu.apilink.config;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;
import org.springframework.mock.env.MockEnvironment;

class RuntimeProfileTest {

	@Test
	void identifiesLocalProdAndLocalOnlyProfilesAccurately() {
		MockEnvironment defaultEnv = new MockEnvironment();
		RuntimeProfile defaultProfile = new RuntimeProfile(defaultEnv);
		assertThat(defaultProfile.isLocal()).isFalse();
		assertThat(defaultProfile.isProd()).isFalse();
		assertThat(defaultProfile.isLocalOnly()).isFalse();

		MockEnvironment localEnv = new MockEnvironment().withProperty("spring.profiles.active", "local");
		localEnv.setActiveProfiles("local");
		RuntimeProfile localProfile = new RuntimeProfile(localEnv);
		assertThat(localProfile.isLocal()).isTrue();
		assertThat(localProfile.isProd()).isFalse();
		assertThat(localProfile.isLocalOnly()).isTrue();

		MockEnvironment bothEnv = new MockEnvironment();
		bothEnv.setActiveProfiles("local", "prod");
		RuntimeProfile bothProfile = new RuntimeProfile(bothEnv);
		assertThat(bothProfile.isLocal()).isTrue();
		assertThat(bothProfile.isProd()).isTrue();
		assertThat(bothProfile.isLocalOnly()).isFalse();
	}

}
