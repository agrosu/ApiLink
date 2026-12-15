package org.arrowcast.apilink.config;

import java.util.Set;

import org.springframework.boot.autoconfigure.AutoConfigurationImportFilter;
import org.springframework.boot.autoconfigure.AutoConfigurationMetadata;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.context.EnvironmentAware;
import org.springframework.core.env.Environment;

/**
 * Excludes Spring Boot 4.2.0 modular JDBC and Flyway auto-configurations when
 * {@code apilink.oauth.enabled} is not {@code true}, allowing static-only deployments
 * to boot with zero PostgreSQL dependencies.
 */
public final class OAuthAutoConfigurationImportFilter implements AutoConfigurationImportFilter, EnvironmentAware {

    private static final String OAUTH_ENABLED_PROPERTY = "apilink.oauth.enabled";

    private static final Set<String> EXCLUDED_WHEN_OAUTH_DISABLED = Set.of(
            "org.springframework.boot.jdbc.autoconfigure.DataSourceAutoConfiguration",
            "org.springframework.boot.jdbc.autoconfigure.DataSourceInitializationAutoConfiguration",
            "org.springframework.boot.jdbc.autoconfigure.DataSourceTransactionManagerAutoConfiguration",
            "org.springframework.boot.jdbc.autoconfigure.JdbcClientAutoConfiguration",
            "org.springframework.boot.jdbc.autoconfigure.JdbcTemplateAutoConfiguration",
            "org.springframework.boot.flyway.autoconfigure.FlywayAutoConfiguration"
    );

    private Environment environment;

    @Override
    public void setEnvironment(Environment environment) {
        this.environment = environment;
    }

    @Override
    public boolean[] match(String[] autoConfigurationClasses, AutoConfigurationMetadata autoConfigurationMetadata) {
        boolean oauthEnabled = isOAuthEnabled();
        boolean[] matches = new boolean[autoConfigurationClasses.length];
        for (int i = 0; i < autoConfigurationClasses.length; i++) {
            String className = autoConfigurationClasses[i];
            matches[i] = oauthEnabled || className == null || !EXCLUDED_WHEN_OAUTH_DISABLED.contains(className);
        }
        return matches;
    }

    private boolean isOAuthEnabled() {
        if (environment == null) {
            return false;
        }
        try {
            return Binder.get(environment)
                    .bind(OAUTH_ENABLED_PROPERTY, Boolean.class)
                    .orElse(false);
        } catch (RuntimeException ex) {
            return false;
        }
    }
}
