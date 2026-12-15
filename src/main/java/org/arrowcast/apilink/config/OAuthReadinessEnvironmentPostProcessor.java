package org.arrowcast.apilink.config;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import org.springframework.boot.EnvironmentPostProcessor;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.context.config.ConfigDataEnvironmentPostProcessor;
import org.springframework.boot.context.properties.bind.Bindable;
import org.springframework.boot.context.properties.bind.Binder;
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
        Binder binder = Binder.get(environment);
        boolean oauthEnabled;
        try {
            oauthEnabled = binder.bind(OAUTH_ENABLED_PROPERTY, Boolean.class).orElse(false);
        } catch (RuntimeException ex) {
            return;
        }
        if (!oauthEnabled) {
            return;
        }

        List<String> existing = binder
                .bind(READINESS_INCLUDE_PROPERTY, Bindable.listOf(String.class))
                .orElseGet(() -> List.of("readinessState"));
        List<String> merged = new ArrayList<>();
        boolean alreadyIncludesDb = false;
        for (String entry : existing) {
            if (entry == null || entry.isBlank()) {
                continue;
            }
            String trimmed = entry.trim();
            if ("db".equals(trimmed)) {
                alreadyIncludesDb = true;
            }
            if (!merged.contains(trimmed)) {
                merged.add(trimmed);
            }
        }
        if (merged.isEmpty()) {
            merged.add("readinessState");
        }
        if (!alreadyIncludesDb) {
            merged.add("db");
        }

        environment.getPropertySources().addFirst(
                new MapPropertySource(PROPERTY_SOURCE_NAME, Map.of(READINESS_INCLUDE_PROPERTY, String.join(",", merged))));
    }
}
