package org.arrowcast.apilink.http;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.Objects;

import org.apache.hc.client5.http.DnsResolver;
import org.apache.hc.client5.http.SystemDefaultDnsResolver;

/**
 * Stateless Apache HttpClient 5 {@link DnsResolver} validating every resolved
 * {@link InetAddress} via {@link SsrfIpValidator} immediately before socket connect,
 * preventing TOCTOU DNS-rebinding attacks against internal metadata endpoints.
 */
public final class SsrfValidatingDnsResolver implements DnsResolver {

    private final SsrfIpValidator ipValidator;
    private final DnsResolver delegate;

    public SsrfValidatingDnsResolver(SsrfIpValidator ipValidator) {
        this(ipValidator, SystemDefaultDnsResolver.INSTANCE);
    }

    public SsrfValidatingDnsResolver(SsrfIpValidator ipValidator, DnsResolver delegate) {
        this.ipValidator = Objects.requireNonNull(ipValidator, "ipValidator must not be null");
        this.delegate = Objects.requireNonNull(delegate, "delegate must not be null");
    }

    @Override
    public InetAddress[] resolve(String host) throws UnknownHostException {
        if (host == null || host.isBlank()) {
            throw new SsrfBlockedException("Outbound host must not be blank");
        }
        InetAddress[] addresses = delegate.resolve(host);
        if (addresses == null || addresses.length == 0) {
            throw new UnknownHostException("No addresses resolved for host: " + host);
        }
        for (InetAddress address : addresses) {
            ipValidator.validate(address);
        }
        return addresses;
    }

    @Override
    public String resolveCanonicalHostname(String host) throws UnknownHostException {
        return delegate.resolveCanonicalHostname(host);
    }
}
