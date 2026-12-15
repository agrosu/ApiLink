package org.arrowcast.apilink.oauth;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.TimeUnit;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import io.github.bucket4j.Bandwidth;
import io.github.bucket4j.Bucket;
import io.github.bucket4j.ConsumptionProbe;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.arrowcast.apilink.config.ApiLinkProperties;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.Ordered;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Enforces per-client-IP rate limiting on public browser OAuth endpoints
 * ({@code /oauth/launch/*} and {@code /oauth/*\/callback}) using a bounded
 * Caffeine cache ({@code maxEntries = 10_000}, 5-minute idle expiration) of Bucket4j token buckets.
 */
public final class OAuthEndpointRateLimitFilter extends OncePerRequestFilter {

    public static final int FILTER_ORDER = Ordered.HIGHEST_PRECEDENCE + 10;
    public static final long MAX_ENTRIES = 10_000L;
    public static final Duration BUCKET_EXPIRE_AFTER_ACCESS = Duration.ofMinutes(5);

    private final int requestsPerMinute;
    private final Cache<String, Bucket> bucketsByIp;

    public OAuthEndpointRateLimitFilter(int requestsPerMinute) {
        this(requestsPerMinute, MAX_ENTRIES);
    }

    OAuthEndpointRateLimitFilter(int requestsPerMinute, long maxEntries) {
        if (requestsPerMinute <= 0) {
            throw new IllegalArgumentException("requestsPerMinute must be > 0");
        }
        if (maxEntries <= 0) {
            throw new IllegalArgumentException("maxEntries must be > 0");
        }
        this.requestsPerMinute = requestsPerMinute;
        this.bucketsByIp = Caffeine.newBuilder()
                .maximumSize(maxEntries)
                .expireAfterAccess(BUCKET_EXPIRE_AFTER_ACCESS)
                .build();
    }

    @Override
    protected void doFilterInternal(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain filterChain
    ) throws ServletException, IOException {
        String path = stripContextPath(request.getRequestURI(), request.getContextPath());
        if (!isProtectedPublicOAuthPath(path)) {
            filterChain.doFilter(request, response);
            return;
        }

        String clientIp = request.getRemoteAddr();
        String key = (clientIp == null || clientIp.isBlank()) ? "unknown" : clientIp;
        Bucket bucket = resolveBucket(key);
        ConsumptionProbe probe = bucket.tryConsumeAndReturnRemaining(1L);

        if (!probe.isConsumed()) {
            long waitSeconds = Math.max(1L, TimeUnit.NANOSECONDS.toSeconds(probe.getNanosToWaitForRefill()) + 1L);
            response.setStatus(HttpStatus.TOO_MANY_REQUESTS.value());
            response.setHeader(HttpHeaders.RETRY_AFTER, String.valueOf(waitSeconds));
            response.setHeader(HttpHeaders.CACHE_CONTROL, "no-store");
            response.setHeader("Referrer-Policy", "no-referrer");
            response.setContentType(MediaType.TEXT_PLAIN_VALUE);
            response.setCharacterEncoding(StandardCharsets.UTF_8.name());
            response.getWriter().write("Too many OAuth requests; retry later.");
            return;
        }

        filterChain.doFilter(request, response);
    }

    private Bucket resolveBucket(String clientIp) {
        return bucketsByIp.get(clientIp, ip -> createBucket());
    }

    long estimatedBucketCount() {
        bucketsByIp.cleanUp();
        return bucketsByIp.estimatedSize();
    }

    private Bucket createBucket() {
        Bandwidth limit = Bandwidth.builder()
                .capacity(requestsPerMinute)
                .refillGreedy(requestsPerMinute, Duration.ofMinutes(1))
                .build();
        return Bucket.builder().addLimit(limit).build();
    }

    static String stripContextPath(String requestUri, String contextPath) {
        if (requestUri == null) {
            return null;
        }
        if (contextPath != null && !contextPath.isEmpty() && !"/".equals(contextPath)
                && requestUri.startsWith(contextPath)) {
            String stripped = requestUri.substring(contextPath.length());
            return stripped.isEmpty() ? "/" : stripped;
        }
        return requestUri;
    }

    static boolean isProtectedPublicOAuthPath(String uri) {
        if (uri == null || !uri.startsWith("/oauth/")) {
            return false;
        }
        if (uri.startsWith("/oauth/launch/") && uri.length() > "/oauth/launch/".length()) {
            return true;
        }
        // Match /oauth/<serviceId>/callback
        if (uri.endsWith("/callback")) {
            String middle = uri.substring("/oauth/".length(), uri.length() - "/callback".length());
            return !middle.isEmpty() && !middle.contains("/");
        }
        return false;
    }

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnProperty(prefix = "apilink.oauth", name = "enabled", havingValue = "true")
    public static class RegistrationConfig {

        @Bean
        public FilterRegistrationBean<OAuthEndpointRateLimitFilter> oauthEndpointRateLimitFilterRegistration(
                ApiLinkProperties properties
        ) {
            FilterRegistrationBean<OAuthEndpointRateLimitFilter> registration =
                    new FilterRegistrationBean<>(
                            new OAuthEndpointRateLimitFilter(properties.oauth().publicEndpointRequestsPerMinute()));
            registration.setOrder(FILTER_ORDER);
            registration.setUrlPatterns(List.of("/oauth/*"));
            return registration;
        }
    }
}
