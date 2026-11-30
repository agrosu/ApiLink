package org.arrowcast.apilink.http;

import java.net.InetAddress;
import java.util.Objects;

/**
 * Pure IPv4, IPv6, IPv4-mapped IPv6 ({@code ::ffff:0:0/96}), and NAT64 CIDR validator
 * blocking private, loopback, link-local (including AWS ECS {@code 169.254.170.2} and
 * IMDS {@code 169.254.169.254}), CGNAT, multicast, documentation, and reserved ranges.
 *
 * <p>Loopback ({@code 127.0.0.0/8} and {@code ::1/128}) is permitted strictly when
 * {@code allowLoopback} is enabled under the {@code local} Spring profile.
 */
public final class SsrfIpValidator {

    private final boolean allowLoopback;

    public SsrfIpValidator(boolean allowLoopback) {
        this.allowLoopback = allowLoopback;
    }

    public boolean allowLoopback() {
        return allowLoopback;
    }

    public void validate(InetAddress address) {
        Objects.requireNonNull(address, "address must not be null");
        if (!isAllowed(address)) {
            throw new SsrfBlockedException("Outbound connection to blocked IP range denied");
        }
    }

    public boolean isAllowed(InetAddress address) {
        if (address == null) {
            return false;
        }
        return isAllowedBytes(address.getAddress());
    }

    /**
     * Validates a raw 4-byte IPv4 or 16-byte IPv6 address directly (including raw
     * 16-byte IPv4-mapped IPv6 {@code ::ffff:0:0/96} addresses prior to JDK unwrapping).
     */
    public boolean isAllowedBytes(byte[] rawBytes) {
        if (rawBytes == null) {
            return false;
        }
        if (rawBytes.length == 4) {
            return isAllowedIpv4(rawBytes, 0);
        }
        if (rawBytes.length == 16) {
            return isAllowedIpv6(rawBytes);
        }
        return false;
    }

    private boolean isAllowedIpv4(byte[] bytes, int offset) {
        int b0 = bytes[offset] & 0xFF;
        int b1 = bytes[offset + 1] & 0xFF;
        int b2 = bytes[offset + 2] & 0xFF;

        // 127.0.0.0/8 — Loopback
        if (b0 == 127) {
            return allowLoopback;
        }
        // 0.0.0.0/8 — "This network" / unspecified
        if (b0 == 0) {
            return false;
        }
        // 10.0.0.0/8 — RFC 1918 private
        if (b0 == 10) {
            return false;
        }
        // 100.64.0.0/10 — RFC 6598 CGNAT
        if (b0 == 100 && (b1 & 0xC0) == 64) {
            return false;
        }
        // 169.254.0.0/16 — Link-local, AWS ECS task metadata (169.254.170.2), IMDS (169.254.169.254)
        if (b0 == 169 && b1 == 254) {
            return false;
        }
        // 172.16.0.0/12 — RFC 1918 private
        if (b0 == 172 && (b1 & 0xF0) == 16) {
            return false;
        }
        // 192.0.2.0/24 — RFC 5737 TEST-NET-1
        if (b0 == 192 && b1 == 0 && b2 == 2) {
            return false;
        }
        // 192.168.0.0/16 — RFC 1918 private
        if (b0 == 192 && b1 == 168) {
            return false;
        }
        // 198.18.0.0/15 — RFC 2544 benchmarking
        if (b0 == 198 && (b1 & 0xFE) == 18) {
            return false;
        }
        // 198.51.100.0/24 — RFC 5737 TEST-NET-2
        if (b0 == 198 && b1 == 51 && b2 == 100) {
            return false;
        }
        // 203.0.113.0/24 — RFC 5737 TEST-NET-3
        if (b0 == 203 && b1 == 0 && b2 == 113) {
            return false;
        }
        // 224.0.0.0/4 — Multicast & 240.0.0.0/4 — Reserved / Broadcast
        if (b0 >= 224) {
            return false;
        }
        return true;
    }

    private boolean isAllowedIpv6(byte[] b) {
        // ::1/128 — IPv6 loopback
        if (isZeroRange(b, 0, 15) && (b[15] & 0xFF) == 1) {
            return allowLoopback;
        }
        // ::/128 — Unspecified (and deprecated ::/96 IPv4-compatible space)
        if (isZeroRange(b, 0, 12)) {
            return false;
        }
        // ::ffff:0:0/96 — IPv4-mapped IPv6: unwrap low 32 bits and apply IPv4 policy
        if (isZeroRange(b, 0, 10) && (b[10] & 0xFF) == 0xFF && (b[11] & 0xFF) == 0xFF) {
            return isAllowedIpv4(b, 12);
        }

        int b0 = b[0] & 0xFF;
        int b1 = b[1] & 0xFF;
        int b2 = b[2] & 0xFF;
        int b3 = b[3] & 0xFF;
        int b4 = b[4] & 0xFF;
        int b5 = b[5] & 0xFF;

        // fe80::/10 — Link-local
        if (b0 == 0xFE && (b1 & 0xC0) == 0x80) {
            return false;
        }
        // fec0::/10 — Deprecated site-local
        if (b0 == 0xFE && (b1 & 0xC0) == 0xC0) {
            return false;
        }
        // fc00::/7 — Unique Local Address (ULA)
        if ((b0 & 0xFE) == 0xFC) {
            return false;
        }
        // ff00::/8 — Multicast
        if (b0 == 0xFF) {
            return false;
        }
        // 100::/64 — Discard-Only Address Block (RFC 6666)
        if (b0 == 0x01 && isZeroRange(b, 1, 8)) {
            return false;
        }
        // 2001:db8::/32 — Documentation (RFC 3849)
        if (b0 == 0x20 && b1 == 0x01 && b2 == 0x0D && b3 == 0xB8) {
            return false;
        }
        // 64:ff9b::/96 — Well-Known NAT64 Prefix (RFC 6052)
        if (b0 == 0x00 && b1 == 0x64 && b2 == 0xFF && b3 == 0x9B && isZeroRange(b, 4, 12)) {
            return false;
        }
        // 64:ff9b:1::/48 — Local-Use NAT64 Prefix (RFC 8215)
        if (b0 == 0x00 && b1 == 0x64 && b2 == 0xFF && b3 == 0x9B && b4 == 0x00 && b5 == 0x01) {
            return false;
        }
        return true;
    }

    private static boolean isZeroRange(byte[] bytes, int startInclusive, int endExclusive) {
        for (int i = startInclusive; i < endExclusive; i++) {
            if (bytes[i] != 0) {
                return false;
            }
        }
        return true;
    }
}
