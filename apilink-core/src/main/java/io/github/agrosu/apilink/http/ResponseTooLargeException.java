package io.github.agrosu.apilink.http;

public final class ResponseTooLargeException extends RuntimeException {

	private final int maxBytes;

	public ResponseTooLargeException(String message, int maxBytes) {
		super(message);
		this.maxBytes = maxBytes;
	}

	public int maxBytes() {
		return maxBytes;
	}

}
