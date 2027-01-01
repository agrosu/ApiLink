package io.github.agrosu.apilink.config;

import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Configuration;

@Configuration(proxyBeanMethods = false)
@EnableConfigurationProperties(ApiLinkProperties.class)
public class ApiLinkCoreConfiguration {

}
