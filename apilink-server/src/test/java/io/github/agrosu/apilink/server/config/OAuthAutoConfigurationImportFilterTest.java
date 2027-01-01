package io.github.agrosu.apilink.server.config;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;
import org.springframework.mock.env.MockEnvironment;

class OAuthAutoConfigurationImportFilterTest {

	private static final String[] CANDIDATES = {
			"org.springframework.boot.jdbc.autoconfigure.DataSourceAutoConfiguration",
			"org.springframework.boot.hibernate.autoconfigure.HibernateJpaAutoConfiguration",
			"org.springframework.boot.data.jpa.autoconfigure.DataJpaRepositoriesAutoConfiguration",
			"org.springframework.boot.flyway.autoconfigure.FlywayAutoConfiguration",
			"com.example.UnrelatedAutoConfiguration", null };

	@Test
	void excludesJdbcAndFlywayWhenOAuthDisabledMissingInvalidOrEnvironmentNull() {
		OAuthAutoConfigurationImportFilter nullEnv = new OAuthAutoConfigurationImportFilter();
		assertThat(nullEnv.match(CANDIDATES, null)).containsExactly(false, false, false, false, true, true);

		OAuthAutoConfigurationImportFilter disabled = new OAuthAutoConfigurationImportFilter();
		disabled.setEnvironment(new MockEnvironment().withProperty("apilink.oauth.enabled", "false"));
		assertThat(disabled.match(CANDIDATES, null)).containsExactly(false, false, false, false, true, true);

		OAuthAutoConfigurationImportFilter invalid = new OAuthAutoConfigurationImportFilter();
		invalid.setEnvironment(new MockEnvironment().withProperty("apilink.oauth.enabled", "not-a-bool"));
		assertThat(invalid.match(CANDIDATES, null)).containsExactly(false, false, false, false, true, true);
	}

	@Test
	void includesAllAutoConfigurationsWhenOAuthEnabled() {
		OAuthAutoConfigurationImportFilter enabled = new OAuthAutoConfigurationImportFilter();
		enabled.setEnvironment(new MockEnvironment().withProperty("apilink.oauth.enabled", "true"));
		assertThat(enabled.match(CANDIDATES, null)).containsExactly(true, true, true, true, true, true);
	}

}
