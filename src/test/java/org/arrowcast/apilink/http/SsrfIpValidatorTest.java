package org.arrowcast.apilink.http;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.net.InetAddress;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class SsrfIpValidatorTest {

    private final SsrfIpValidator prodValidator = new SsrfIpValidator(false);
    private final SsrfIpValidator localValidator = new SsrfIpValidator(true);

    @ParameterizedTest
    @ValueSource(strings = {
            "127.0.0.1",
            "127.255.255.254",
            "10.0.0.1",
            "10.255.255.254",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.0.1",
            "192.168.255.254",
            "169.254.170.2",
            "169.254.169.254",
            "100.64.0.1",
            "100.127.255.254",
            "0.0.0.0",
            "0.1.2.3",
            "192.0.0.1",
            "192.0.0.170",
            "192.0.0.171",
            "192.0.2.1",
            "192.88.99.1",
            "198.18.0.1",
            "198.19.255.254",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "239.255.255.255",
            "240.0.0.1",
            "255.255.255.255"
    })
    void blocksPrivateMetadataAndReservedIpv4RangesInProdMode(String ip) throws Exception {
        InetAddress addr = InetAddress.getByName(ip);
        assertThat(prodValidator.isAllowed(addr)).isFalse();
        assertThatThrownBy(() -> prodValidator.validate(addr))
                .isInstanceOf(SsrfBlockedException.class);
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "1.1.1.1",
            "8.8.8.8",
            "93.184.216.34",
            "100.63.255.255",
            "100.128.0.1",
            "172.15.255.255",
            "172.32.0.1",
            "192.0.1.1",
            "192.0.3.1",
            "192.88.100.1",
            "198.17.255.255",
            "198.20.0.1"
    })
    void allowsPublicIpv4AddressesAndAdjacentBoundaries(String ip) throws Exception {
        InetAddress addr = InetAddress.getByName(ip);
        assertThat(prodValidator.isAllowed(addr)).isTrue();
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "::1",
            "::",
            "fe80::1",
            "febf::1",
            "fc00::1",
            "fd12:3456:789a::1",
            "ff02::1",
            "100::1",
            "2001::4136:e378:8000:63bf:3fff:fdd2",
            "2001:db8::1",
            "2002:a9fe:a9fe::1",
            "2002:7f00:1::1",
            "2002:0a00:0001::1",
            "64:ff9b::169.254.170.2",
            "64:ff9b:1::1",
            "::ffff:0:169.254.169.254",
            "::ffff:0:10.0.0.1",
            "::ffff:169.254.170.2",
            "::ffff:10.0.0.1",
            "::ffff:127.0.0.1"
    })
    void blocksPrivateLinkLocalNat64AndIpv4MappedIpv6Ranges(String ip) throws Exception {
        InetAddress addr = InetAddress.getByName(ip);
        assertThat(prodValidator.isAllowed(addr)).isFalse();
        assertThatThrownBy(() -> prodValidator.validate(addr))
                .isInstanceOf(SsrfBlockedException.class);
    }

    @Test
    void blocksRaw16ByteIpv4MappedMetadataAddressEvenBeforeJdkUnwrapping() {
        byte[] rawMappedEcsMetadata = new byte[] {
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, (byte) 0xFF, (byte) 0xFF,
                (byte) 169, (byte) 254, (byte) 170, 2
        };
        byte[] rawMappedPublic = new byte[] {
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, (byte) 0xFF, (byte) 0xFF,
                93, (byte) 184, (byte) 216, 34
        };

        assertThat(prodValidator.isAllowedBytes(rawMappedEcsMetadata)).isFalse();
        assertThat(localValidator.isAllowedBytes(rawMappedEcsMetadata)).isFalse();
        assertThat(prodValidator.isAllowedBytes(rawMappedPublic)).isTrue();

        byte[] rawSiitTranslated = new byte[] {
                0, 0, 0, 0, 0, 0, 0, 0, (byte) 0xFF, (byte) 0xFF, 0, 0,
                (byte) 169, (byte) 254, (byte) 169, (byte) 254
        };
        assertThat(prodValidator.isAllowedBytes(rawSiitTranslated)).isFalse();
        assertThat(localValidator.isAllowedBytes(rawSiitTranslated)).isFalse();
    }

    @Test
    void allowsPublicIpv6UnicastAddress() throws Exception {
        InetAddress publicV6 = InetAddress.getByName("2606:2800:220:1:248:1893:25c8:1946");
        InetAddress googleDnsV6 = InetAddress.getByName("2001:4860:4860::8888");
        assertThat(prodValidator.isAllowed(publicV6)).isTrue();
        assertThat(prodValidator.isAllowed(googleDnsV6)).isTrue();
    }

    @Test
    void localModeAllowsOnlyLoopbackAndStillBlocksMetadataAndRfc1918() throws Exception {
        assertThat(localValidator.isAllowed(InetAddress.getByName("127.0.0.1"))).isTrue();
        assertThat(localValidator.isAllowed(InetAddress.getByName("::1"))).isTrue();

        assertThat(localValidator.isAllowed(InetAddress.getByName("169.254.170.2"))).isFalse();
        assertThat(localValidator.isAllowed(InetAddress.getByName("169.254.169.254"))).isFalse();
        assertThat(localValidator.isAllowed(InetAddress.getByName("10.0.0.1"))).isFalse();
        assertThat(localValidator.isAllowed(InetAddress.getByName("192.168.1.1"))).isFalse();
        assertThat(localValidator.isAllowed(InetAddress.getByName("fe80::1"))).isFalse();
        assertThat(localValidator.isAllowed(InetAddress.getByName("::ffff:169.254.170.2"))).isFalse();
    }
}
