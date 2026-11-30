package org.arrowcast.apilink.http;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.concurrent.atomic.AtomicInteger;

import org.apache.hc.client5.http.DnsResolver;
import org.junit.jupiter.api.Test;

class SsrfValidatingDnsResolverTest {

    @Test
    void rejectsDnsRebindingOnSubsequentResolution() throws Exception {
        InetAddress publicIp = InetAddress.getByName("93.184.216.34");
        InetAddress ecsMetadataIp = InetAddress.getByName("169.254.170.2");
        AtomicInteger callCount = new AtomicInteger();

        DnsResolver rebindingDelegate = new DnsResolver() {
            @Override
            public InetAddress[] resolve(String host) {
                if (callCount.getAndIncrement() == 0) {
                    return new InetAddress[] { publicIp };
                }
                return new InetAddress[] { ecsMetadataIp };
            }

            @Override
            public String resolveCanonicalHostname(String host) {
                return host;
            }
        };

        SsrfValidatingDnsResolver resolver = new SsrfValidatingDnsResolver(
                new SsrfIpValidator(false), rebindingDelegate);

        assertThat(resolver.resolve("api.rebind.example")).containsExactly(publicIp);
        assertThatThrownBy(() -> resolver.resolve("api.rebind.example"))
                .isInstanceOf(SsrfBlockedException.class);
    }

    @Test
    void failsClosedWhenAnyAddressInMultiRecordAnswerIsPrivate() throws Exception {
        InetAddress publicIp = InetAddress.getByName("93.184.216.34");
        InetAddress privateIp = InetAddress.getByName("10.0.0.5");

        DnsResolver mixedDelegate = new DnsResolver() {
            @Override
            public InetAddress[] resolve(String host) {
                return new InetAddress[] { publicIp, privateIp };
            }

            @Override
            public String resolveCanonicalHostname(String host) {
                return host;
            }
        };

        SsrfValidatingDnsResolver resolver = new SsrfValidatingDnsResolver(
                new SsrfIpValidator(false), mixedDelegate);

        assertThatThrownBy(() -> resolver.resolve("dual.example.com"))
                .isInstanceOf(SsrfBlockedException.class);
    }

    @Test
    void rejectsEmptyResolutionAndBlankHost() {
        DnsResolver emptyDelegate = new DnsResolver() {
            @Override
            public InetAddress[] resolve(String host) {
                return new InetAddress[0];
            }

            @Override
            public String resolveCanonicalHostname(String host) {
                return host;
            }
        };

        SsrfValidatingDnsResolver resolver = new SsrfValidatingDnsResolver(
                new SsrfIpValidator(false), emptyDelegate);

        assertThatThrownBy(() -> resolver.resolve("empty.example.com"))
                .isInstanceOf(UnknownHostException.class);
        assertThatThrownBy(() -> resolver.resolve("   "))
                .isInstanceOf(SsrfBlockedException.class);
    }
}
