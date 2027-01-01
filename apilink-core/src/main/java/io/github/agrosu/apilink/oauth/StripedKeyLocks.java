package io.github.agrosu.apilink.oauth;

import java.util.Objects;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.ReentrantLock;

final class StripedKeyLocks<K> {

	private final ReentrantLock[] stripes;

	private final int mask;

	StripedKeyLocks(int stripeCount) {
		if (stripeCount <= 0 || (stripeCount & (stripeCount - 1)) != 0) {
			throw new IllegalArgumentException("stripeCount must be a positive power of two");
		}
		this.stripes = new ReentrantLock[stripeCount];
		for (int i = 0; i < stripeCount; i++) {
			this.stripes[i] = new ReentrantLock();
		}
		this.mask = stripeCount - 1;
	}

	ReentrantLock lockFor(K key) {
		Objects.requireNonNull(key, "key must not be null");
		int h = key.hashCode();
		int spread = h ^ (h >>> 16);
		return stripes[spread & mask];
	}

	boolean tryLock(K key, long timeoutSeconds) throws InterruptedException {
		return lockFor(key).tryLock(timeoutSeconds, TimeUnit.SECONDS);
	}

}
