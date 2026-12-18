package io.github.agrosu.apilink.config;

import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Configuration;

/**
 * Registers {@link ApiLinkProperties} binding for consumers that import or component-scan
 * {@code apilink-core} without adding {@code @ConfigurationPropertiesScan} themselves.
 * Declares no extra beans of its own.
 */
@Configuration(proxyBeanMethods = false)
@EnableConfigurationProperties(ApiLinkProperties.class)
public class ApiLinkCoreConfiguration {

}
