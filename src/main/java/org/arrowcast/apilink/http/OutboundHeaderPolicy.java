package org.arrowcast.apilink.http;

import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Shared RFC 7230 outbound HTTP header validation policy enforced at startup
 * ({@code default-headers}, {@code static-header}) and at runtime on per-call headers.
 */
public final class OutboundHeaderPolicy {

    public static final Pattern HEADER_NAME_PATTERN = Pattern.compile("^[!#$%&'*+\\-.^_`|~0-9a-zA-Z]+$");

    public static final Set<String> FORBIDDEN_HEADERS = Set.of(
            "authorization",
            "host",
            "cookie",
            "forwarded",
            "transfer-encoding",
            "content-length",
            "connection",
            "te",
            "proxy-authorization",
            "proxy-connection",
            "keep-alive",
            "upgrade",
            "trailer",
            "accept-encoding"
    );

    private OutboundHeaderPolicy() {
    }

    public static boolean isValidHeaderName(String name) {
        return name != null && !name.isBlank() && HEADER_NAME_PATTERN.matcher(name).matches();
    }

    public static boolean isForbiddenHeaderName(String name) {
        if (name == null) {
            return true;
        }
        String lower = name.toLowerCase(Locale.ROOT);
        return FORBIDDEN_HEADERS.contains(lower) || lower.startsWith("x-forwarded-");
    }

    public static boolean containsIllegalHeaderValueChar(String value) {
        if (value == null) {
            return true;
        }
        for (int i = 0; i < value.length(); i++) {
            char ch = value.charAt(i);
            if ((ch < 0x20 && ch != '\t') || ch == 0x7F) {
                return true;
            }
        }
        return false;
    }
}
