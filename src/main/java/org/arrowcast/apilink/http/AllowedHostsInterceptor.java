package org.arrowcast.apilink.http;

import java.io.IOException;
import java.net.URI;
import java.util.Collection;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

import org.springframework.http.HttpRequest;
import org.springframework.http.client.ClientHttpRequestExecution;
import org.springframework.http.client.ClientHttpRequestInterceptor;
import org.springframework.http.client.ClientHttpResponse;

/**
 * Per-service pre-dispatch interceptor verifying outbound scheme ({@code https} outside
 * {@code local}), rejecting raw IP literals outside {@code local}, forbidding embedded
 * URI userinfo, and enforcing exact hostname membership in {@code service.allowed-hosts}.
 */
public final class AllowedHostsInterceptor implements ClientHttpRequestInterceptor {

    private static final Pattern IPV4_LITERAL_PATTERN = Pattern.compile("^\\d{1,3}(\\.\\d{1,3}){3}$");
    private static final Pattern NUMERIC_OR_HEX_HOST_PATTERN = Pattern.compile("^(?:\\d+|0[xX][0-9a-fA-F]+)$");

    private final String serviceId;
    private final Set<String> allowedHosts;
    private final boolean allowLocalHttpAndIpLiterals;

    public AllowedHostsInterceptor(
            String serviceId,
            Collection<String> allowedHosts,
            boolean allowLocalHttpAndIpLiterals
    ) {
        if (serviceId == null || serviceId.isBlank()) {
            throw new IllegalArgumentException("serviceId must not be blank");
        }
        Objects.requireNonNull(allowedHosts, "allowedHosts must not be null");
        this.serviceId = serviceId;
        this.allowedHosts = allowedHosts.stream()
                .filter(Objects::nonNull)
                .map(h -> h.trim().toLowerCase(Locale.ROOT))
                .filter(h -> !h.isEmpty())
                .collect(Collectors.toUnmodifiableSet());
        this.allowLocalHttpAndIpLiterals = allowLocalHttpAndIpLiterals;
    }

    @Override
    public ClientHttpResponse intercept(
            HttpRequest request,
            byte[] body,
            ClientHttpRequestExecution execution
    ) throws IOException {
        validateUri(request.getURI());
        return execution.execute(request, body);
    }

    public void validateUri(URI uri) {
        if (uri == null) {
            throw new SsrfBlockedException("Outbound URI must not be null for service '" + serviceId + "'");
        }
        String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
        boolean schemeAllowed = "https".equals(scheme)
                || (allowLocalHttpAndIpLiterals && "http".equals(scheme));
        if (!schemeAllowed) {
            throw new SsrfBlockedException(
                    "Outbound scheme '" + scheme + "' denied for service '" + serviceId + "'");
        }
        if (uri.getUserInfo() != null) {
            throw new SsrfBlockedException(
                    "Outbound URI userinfo denied for service '" + serviceId + "'");
        }
        String rawHost = uri.getHost();
        if (rawHost == null || rawHost.isBlank()) {
            throw new SsrfBlockedException(
                    "Outbound URI missing host for service '" + serviceId + "'");
        }
        String host = rawHost.toLowerCase(Locale.ROOT);
        if (!allowLocalHttpAndIpLiterals && isRawIpLiteral(host)) {
            throw new SsrfBlockedException(
                    "Raw IP literal destination denied for service '" + serviceId + "'");
        }
        if (!allowedHosts.contains(host)) {
            throw new SsrfBlockedException(
                    "Host '" + host + "' is not in allowed-hosts for service '" + serviceId + "'");
        }
    }

    private static boolean isRawIpLiteral(String host) {
        if (host.startsWith("[") || host.contains(":")) {
            return true;
        }
        return IPV4_LITERAL_PATTERN.matcher(host).matches()
                || NUMERIC_OR_HEX_HOST_PATTERN.matcher(host).matches();
    }
}
