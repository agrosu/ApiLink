package org.arrowcast.apilink.oauth;

import java.io.IOException;
import java.util.List;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.MDC;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.Ordered;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Strips query strings from {@code /oauth/**} request metadata and MDC keys so
 * authorization codes, {@code state}, and error descriptions never leak into logs.
 * Parameter lookup via {@link HttpServletRequest#getParameter(String)} continues to
 * function for Spring MVC controller binding.
 */
public final class OAuthQueryScrubbingFilter extends OncePerRequestFilter {

    public static final int FILTER_ORDER = Ordered.HIGHEST_PRECEDENCE + 5;
    public static final String SANITIZED_URI_ATTRIBUTE = "apilink.oauth.sanitizedUri";

    @Override
    protected void doFilterInternal(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain filterChain
    ) throws ServletException, IOException {
        String sanitizedUri = request.getRequestURI();
        request.setAttribute(SANITIZED_URI_ATTRIBUTE, sanitizedUri);
        MDC.remove("query");
        MDC.remove("query_string");
        MDC.remove("url.query");

        HttpServletRequest scrubbedRequest = new QueryScrubbingRequestWrapper(request);
        try {
            filterChain.doFilter(scrubbedRequest, response);
        } finally {
            MDC.remove("query");
            MDC.remove("query_string");
            MDC.remove("url.query");
        }
    }

    private static final class QueryScrubbingRequestWrapper extends HttpServletRequestWrapper {

        private QueryScrubbingRequestWrapper(HttpServletRequest request) {
            super(request);
        }

        @Override
        public String getQueryString() {
            return null;
        }
    }

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnProperty(prefix = "apilink.oauth", name = "enabled", havingValue = "true")
    public static class RegistrationConfig {

        @Bean
        public FilterRegistrationBean<OAuthQueryScrubbingFilter> oauthQueryScrubbingFilterRegistration() {
            FilterRegistrationBean<OAuthQueryScrubbingFilter> registration =
                    new FilterRegistrationBean<>(new OAuthQueryScrubbingFilter());
            registration.setOrder(FILTER_ORDER);
            registration.setUrlPatterns(List.of("/oauth/*"));
            return registration;
        }
    }
}
