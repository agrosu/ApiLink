package io.github.agrosu.apilink.http;

import java.net.InetAddress;
import java.util.Locale;
import java.util.Objects;
import java.util.regex.Pattern;

public class SsrfIpValidator {

	private static final Pattern NUMERIC_OR_HEX_LABEL = Pattern.compile("^(?:\\d+|0[xX][0-9a-fA-F]+)$");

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

		if (b0 == 127) {
			return allowLoopback;
		}
		if (b0 == 0) {
			return false;
		}
		if (b0 == 10) {
			return false;
		}
		if (b0 == 100 && (b1 & 0xC0) == 64) {
			return false;
		}
		if (b0 == 169 && b1 == 254) {
			return false;
		}
		if (b0 == 172 && (b1 & 0xF0) == 16) {
			return false;
		}
		if (b0 == 192 && b1 == 0 && b2 == 0) {
			return false;
		}
		if (b0 == 192 && b1 == 0 && b2 == 2) {
			return false;
		}
		if (b0 == 192 && b1 == 88 && b2 == 99) {
			return false;
		}
		if (b0 == 192 && b1 == 168) {
			return false;
		}
		if (b0 == 198 && (b1 & 0xFE) == 18) {
			return false;
		}
		if (b0 == 198 && b1 == 51 && b2 == 100) {
			return false;
		}
		if (b0 == 203 && b1 == 0 && b2 == 113) {
			return false;
		}
		if (b0 >= 224) {
			return false;
		}
		return true;
	}

	private boolean isAllowedIpv6(byte[] b) {
		if (isZeroRange(b, 0, 15) && (b[15] & 0xFF) == 1) {
			return allowLoopback;
		}
		if (isZeroRange(b, 0, 12)) {
			return false;
		}
		if (isZeroRange(b, 0, 10) && (b[10] & 0xFF) == 0xFF && (b[11] & 0xFF) == 0xFF) {
			return isAllowedIpv4(b, 12);
		}
		if (isZeroRange(b, 0, 8) && (b[8] & 0xFF) == 0xFF && (b[9] & 0xFF) == 0xFF && b[10] == 0 && b[11] == 0) {
			return false;
		}

		int b0 = b[0] & 0xFF;
		int b1 = b[1] & 0xFF;
		int b2 = b[2] & 0xFF;
		int b3 = b[3] & 0xFF;
		int b4 = b[4] & 0xFF;
		int b5 = b[5] & 0xFF;

		if (b0 == 0xFE && (b1 & 0xC0) == 0x80) {
			return false;
		}
		if (b0 == 0xFE && (b1 & 0xC0) == 0xC0) {
			return false;
		}
		if ((b0 & 0xFE) == 0xFC) {
			return false;
		}
		if (b0 == 0xFF) {
			return false;
		}
		if (b0 == 0x01 && isZeroRange(b, 1, 8)) {
			return false;
		}
		if (b0 == 0x20 && b1 == 0x01 && b2 == 0x00 && b3 == 0x00) {
			return false;
		}
		if (b0 == 0x20 && b1 == 0x01 && b2 == 0x0D && b3 == 0xB8) {
			return false;
		}
		if (b0 == 0x20 && b1 == 0x02) {
			return false;
		}
		if (b0 == 0x00 && b1 == 0x64 && b2 == 0xFF && b3 == 0x9B && isZeroRange(b, 4, 12)) {
			return false;
		}
		if (b0 == 0x00 && b1 == 0x64 && b2 == 0xFF && b3 == 0x9B && b4 == 0x00 && b5 == 0x01) {
			return false;
		}
		return true;
	}

	public static String normalizeHostForMatch(String host) {
		if (host == null) {
			return "";
		}
		String normalized = host.trim().toLowerCase(Locale.ROOT);
		if (normalized.length() >= 2 && normalized.startsWith("[") && normalized.endsWith("]")) {
			return normalized.substring(1, normalized.length() - 1);
		}
		return normalized;
	}

	public static boolean isRawIpLiteral(String host) {
		if (host == null || host.isBlank()) {
			return false;
		}
		String normalized = host.trim();
		if (normalized.endsWith(".")) {
			normalized = normalized.substring(0, normalized.length() - 1);
			if (normalized.isEmpty()) {
				return false;
			}
		}
		if (normalized.startsWith("[") || normalized.contains(":")) {
			return true;
		}
		String[] labels = normalized.split("\\.", -1);
		for (String label : labels) {
			if (!NUMERIC_OR_HEX_LABEL.matcher(label).matches()) {
				return false;
			}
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
