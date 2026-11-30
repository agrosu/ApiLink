package org.arrowcast.apilink.config;

import java.util.Arrays;
import java.util.Map;

import org.springframework.boot.EnvironmentPostProcessor;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.context.config.ConfigDataEnvironmentPostProcessor;
import org.springframework.core.Ordered;
import org.springframework.core.env.ConfigurableEnvironment;
import org.springframework.core.env.MapPropertySource;

/**
 * Appends {@code db} to {@code management.endpoint.health.group.readiness.include}
 * when {@code apilink.oauth.enabled=true} so ECS readiness probes verify PostgreSQL
 * connectivity whenever the OAuth 2.0 Token Vault is active.
 */
public final class OAuthReadinessEnvironmentPostProcessor implements EnvironmentPostProcessor, Ordered {

    private static final String OAUTH_ENABLED_PROPERTY = "apilink.oauth.enabled";
    private static final String READINESS_INCLUDE_PROPERTY = "management.endpoint.health.group.readiness.include";
    private static final String PROPERTY_SOURCE_NAME = "apilinkOAuthReadinessProperties";

    @Override
    public int getOrder() {
        return ConfigDataEnvironmentPostProcessor.ORDER + 10;
    }

    @Override
    public void postProcessEnvironment(ConfigurableEnvironment environment, SpringApplication application) {
        boolean oauthEnabled = Boolean.parseBoolean(environment.getProperty(OAUTH_ENABLED_PROPERTY, "false"));
        if (!oauthEnabled) {
            return;
        }

        String existing = environment.getProperty(READINESS_INCLUDE_PROPERTY, "readinessState");
        boolean alreadyIncludesDb = Arrays.stream(existing.split(","))
                .map(String::trim)
                .anyMatch("db"::equals);
        String updated = alreadyIncludesDb
                ? existing
                : (existing.isBlank() ? "readinessState,db" : existing + ",db");

        environment.getPropertySources().addFirst(
                new MapPropertySource(PROPERTY_SOURCE_NAME, Map.of(READINESS_INCLUDE_PROPERTY, updated)));
    }
}
