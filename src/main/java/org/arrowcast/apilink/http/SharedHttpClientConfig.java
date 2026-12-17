package org.arrowcast.apilink.http;

import java.time.Duration;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;

import org.apache.hc.client5.http.config.ConnectionConfig;
import org.apache.hc.client5.http.impl.classic.CloseableHttpClient;
import org.apache.hc.client5.http.impl.classic.HttpClientBuilder;
import org.apache.hc.client5.http.impl.io.PoolingHttpClientConnectionManager;
import org.apache.hc.client5.http.impl.io.PoolingHttpClientConnectionManagerBuilder;
import org.apache.hc.core5.util.TimeValue;
import org.apache.hc.core5.util.Timeout;
import org.arrowcast.apilink.config.ApiLinkProperties;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.env.Environment;
import org.springframework.core.env.Profiles;
import org.springframework.http.client.HttpComponentsClientHttpRequestFactory;
import org.springframework.web.client.RestClient;

/**
 * Configures two dedicated, SSRF-hardened Apache HttpClient 5 pools (OAuth 2.0 vs OpenAPI)
 * sharing the stateless {@link SsrfValidatingDnsResolver}, with redirects, automatic retries,
 * content decompression, and cookie management disabled, plus per-service {@link RestClient}
 * instances wired with {@link AllowedHostsInterceptor} and explicit connect/read timeouts.
 */
@Configuration(proxyBeanMethods = false)
public class SharedHttpClientConfig {

    public static final int OAUTH_MAX_CONN_TOTAL = 20;
    public static final int OAUTH_MAX_CONN_PER_ROUTE = 10;
    public static final int OAUTH_CONNECT_TIMEOUT_MS = 3_000;
    public static final int OAUTH_READ_TIMEOUT_MS = 7_000;

    public static final int OPENAPI_MAX_CONN_TOTAL = 64;
    public static final int OPENAPI_MAX_CONN_PER_ROUTE = 16;
    public static final long IDLE_EVICTION_SECONDS = 30L;

    @Bean
    public SsrfIpValidator ssrfIpValidator(Environment environment) {
        boolean allowLoopback = isLocalOnlyProfile(environment);
        return new SsrfIpValidator(allowLoopback);
    }

    @Bean
    public SsrfValidatingDnsResolver ssrfValidatingDnsResolver(SsrfIpValidator ssrfIpValidator) {
        return new SsrfValidatingDnsResolver(ssrfIpValidator);
    }

    @Bean
    public BoundedStreamReader boundedStreamReader() {
        return new BoundedStreamReader();
    }

    @Bean(name = "oauthHttpClient", destroyMethod = "close")
    public CloseableHttpClient oauthHttpClient(SsrfValidatingDnsResolver dnsResolver) {
        return buildOAuthHttpClient(dnsResolver);
    }

    @Bean(name = "openApiHttpClient", destroyMethod = "close")
    public CloseableHttpClient openApiHttpClient(
            SsrfValidatingDnsResolver dnsResolver,
            ApiLinkProperties properties
    ) {
        return buildOpenApiHttpClient(dnsResolver, properties);
    }

    @Bean
    public ServiceRestClients serviceRestClients(
            @Qualifier("oauthHttpClient") CloseableHttpClient oauthHttpClient,
            @Qualifier("openApiHttpClient") CloseableHttpClient openApiHttpClient,
            ApiLinkProperties properties,
            Environment environment
    ) {
        boolean allowLocal = isLocalOnlyProfile(environment);
        return buildServiceRestClients(oauthHttpClient, openApiHttpClient, properties, allowLocal);
    }

    public static CloseableHttpClient buildOAuthHttpClient(SsrfValidatingDnsResolver dnsResolver) {
        ConnectionConfig defaultConfig = ConnectionConfig.custom()
                .setConnectTimeout(Timeout.ofMilliseconds(OAUTH_CONNECT_TIMEOUT_MS))
                .setSocketTimeout(Timeout.ofMilliseconds(OAUTH_READ_TIMEOUT_MS))
                .build();

        PoolingHttpClientConnectionManager cm = PoolingHttpClientConnectionManagerBuilder.create()
                .setDnsResolver(dnsResolver)
                .setMaxConnTotal(OAUTH_MAX_CONN_TOTAL)
                .setMaxConnPerRoute(OAUTH_MAX_CONN_PER_ROUTE)
                .setDefaultConnectionConfig(defaultConfig)
                .build();

        return createHardenedClient(cm);
    }

    public static CloseableHttpClient buildOpenApiHttpClient(
            SsrfValidatingDnsResolver dnsResolver,
            ApiLinkProperties properties
    ) {
        int defaultConnectMs = properties.defaults().connectTimeoutMs();
        ConnectionConfig defaultConfig = ConnectionConfig.custom()
                .setConnectTimeout(Timeout.ofMilliseconds(defaultConnectMs))
                .build();

        Map<String, ConnectionConfig> perHostConnectConfigs = buildPerHostConnectConfigs(properties);

        PoolingHttpClientConnectionManager cm = PoolingHttpClientConnectionManagerBuilder.create()
                .setDnsResolver(dnsResolver)
                .setMaxConnTotal(OPENAPI_MAX_CONN_TOTAL)
                .setMaxConnPerRoute(OPENAPI_MAX_CONN_PER_ROUTE)
                .setDefaultConnectionConfig(defaultConfig)
                .setConnectionConfigResolver(route -> {
                    if (route == null || route.getTargetHost() == null) {
                        return defaultConfig;
                    }
                    String host = route.getTargetHost().getHostName().toLowerCase(Locale.ROOT);
                    return perHostConnectConfigs.getOrDefault(host, defaultConfig);
                })
                .build();

        return createHardenedClient(cm);
    }

    public static ServiceRestClients buildServiceRestClients(
            CloseableHttpClient oauthHttpClient,
            CloseableHttpClient openApiHttpClient,
            ApiLinkProperties properties,
            boolean allowLocal
    ) {
        Map<String, RestClient> openApiClients = new LinkedHashMap<>();
        Map<String, RestClient> oauthClients = new LinkedHashMap<>();

        for (Map.Entry<String, ApiLinkProperties.ServiceConfig> entry : properties.services().entrySet()) {
            String serviceId = entry.getKey();
            ApiLinkProperties.ServiceConfig service = entry.getValue();
            if (service == null) {
                continue;
            }

            int openApiConnectMs = service.effectiveConnectTimeoutMs(properties.defaults());
            int openApiReadMs = service.effectiveReadTimeoutMs(properties.defaults());
            AllowedHostsInterceptor interceptor = new AllowedHostsInterceptor(
                    serviceId, service.allowedHosts(), allowLocal);

            openApiClients.put(serviceId, createRestClient(
                    openApiHttpClient, interceptor, openApiConnectMs, openApiReadMs));

            if (service.auth() != null
                    && (service.auth().isOAuth2AuthorizationCode() || service.auth().isOAuth2ClientCredentials())) {
                oauthClients.put(serviceId, createRestClient(
                        oauthHttpClient, interceptor, OAUTH_CONNECT_TIMEOUT_MS, OAUTH_READ_TIMEOUT_MS));
            }
        }

        return new ServiceRestClients(
                Collections.unmodifiableMap(openApiClients),
                Collections.unmodifiableMap(oauthClients)
        );
    }

    public static RestClient createRestClient(
            CloseableHttpClient httpClient,
            AllowedHostsInterceptor allowedHostsInterceptor,
            int connectionRequestTimeoutMs,
            int readTimeoutMs
    ) {
        HttpComponentsClientHttpRequestFactory factory = new HttpComponentsClientHttpRequestFactory(httpClient);
        factory.setConnectionRequestTimeout(Duration.ofMillis(connectionRequestTimeoutMs));
        factory.setReadTimeout(Duration.ofMillis(readTimeoutMs));

        return RestClient.builder()
                .requestFactory(factory)
                .requestInterceptor(allowedHostsInterceptor)
                .build();
    }

    private static CloseableHttpClient createHardenedClient(PoolingHttpClientConnectionManager cm) {
        return HttpClientBuilder.create()
                .setConnectionManager(cm)
                .disableRedirectHandling()
                .disableAutomaticRetries()
                .disableContentCompression()
                .disableCookieManagement()
                .evictExpiredConnections()
                .evictIdleConnections(TimeValue.ofSeconds(IDLE_EVICTION_SECONDS))
                .build();
    }

    private static Map<String, ConnectionConfig> buildPerHostConnectConfigs(ApiLinkProperties properties) {
        Map<String, Integer> minConnectMsByHost = new HashMap<>();
        for (ApiLinkProperties.ServiceConfig service : properties.services().values()) {
            if (service == null) {
                continue;
            }
            int connectMs = service.effectiveConnectTimeoutMs(properties.defaults());
            for (String rawHost : service.allowedHosts()) {
                if (rawHost == null || rawHost.isBlank()) {
                    continue;
                }
                String host = rawHost.trim().toLowerCase(Locale.ROOT);
                minConnectMsByHost.merge(host, connectMs, Math::min);
            }
        }
        Map<String, ConnectionConfig> configs = new HashMap<>(minConnectMsByHost.size());
        for (Map.Entry<String, Integer> entry : minConnectMsByHost.entrySet()) {
            configs.put(entry.getKey(), ConnectionConfig.custom()
                    .setConnectTimeout(Timeout.ofMilliseconds(entry.getValue()))
                    .build());
        }
        return configs;
    }

    private static boolean isLocalOnlyProfile(Environment environment) {
        return environment.acceptsProfiles(Profiles.of("local"))
                && !environment.acceptsProfiles(Profiles.of("prod"));
    }

    /**
     * Immutable registry of per-service {@link RestClient} instances bound to the dedicated
     * OpenAPI and OAuth 2.0 HTTP pools.
     */
    public record ServiceRestClients(
            Map<String, RestClient> openApiClients,
            Map<String, RestClient> oauthClients
    ) {

        public ServiceRestClients {
            openApiClients = openApiClients == null ? Map.of() : Map.copyOf(openApiClients);
            oauthClients = oauthClients == null ? Map.of() : Map.copyOf(oauthClients);
        }

        public RestClient openApiClient(String serviceId) {
            Objects.requireNonNull(serviceId, "serviceId must not be null");
            RestClient client = openApiClients.get(serviceId);
            if (client == null) {
                throw new IllegalArgumentException("No OpenAPI RestClient configured for service: " + serviceId);
            }
            return client;
        }

        public RestClient oauthClient(String serviceId) {
            Objects.requireNonNull(serviceId, "serviceId must not be null");
            RestClient client = oauthClients.get(serviceId);
            if (client == null) {
                throw new IllegalArgumentException("No OAuth RestClient configured for service: " + serviceId);
            }
            return client;
        }
    }
}
