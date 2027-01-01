package io.github.agrosu.apilink.server.oauth;

import java.io.Serializable;
import java.util.Objects;

import io.github.agrosu.apilink.spi.OwnerServiceKey;
import jakarta.persistence.Column;
import jakarta.persistence.Embeddable;

@Embeddable
class OAuthTokenId implements Serializable {

	@Column(name = "owner_id", nullable = false, length = 64)
	private String ownerId;

	@Column(name = "service_id", nullable = false, length = 64)
	private String serviceId;

	protected OAuthTokenId() {
	}

	OAuthTokenId(String ownerId, String serviceId) {
		this.ownerId = Objects.requireNonNull(ownerId, "ownerId must not be null");
		this.serviceId = Objects.requireNonNull(serviceId, "serviceId must not be null");
	}

	static OAuthTokenId from(OwnerServiceKey key) {
		Objects.requireNonNull(key, "key must not be null");
		return new OAuthTokenId(key.ownerId(), key.serviceId());
	}

	String getOwnerId() {
		return ownerId;
	}

	String getServiceId() {
		return serviceId;
	}

	@Override
	public boolean equals(Object o) {
		if (this == o) {
			return true;
		}
		if (!(o instanceof OAuthTokenId other)) {
			return false;
		}
		return Objects.equals(ownerId, other.ownerId) && Objects.equals(serviceId, other.serviceId);
	}

	@Override
	public int hashCode() {
		return Objects.hash(ownerId, serviceId);
	}

}
