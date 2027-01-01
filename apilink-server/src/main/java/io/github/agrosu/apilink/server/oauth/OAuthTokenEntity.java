package io.github.agrosu.apilink.server.oauth;

import java.time.Instant;
import java.util.Objects;

import io.github.agrosu.apilink.spi.OAuthTokenRecord;
import jakarta.persistence.Column;
import jakarta.persistence.EmbeddedId;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.PostLoad;
import jakarta.persistence.PostPersist;
import jakarta.persistence.Table;
import jakarta.persistence.Transient;
import org.hibernate.annotations.Formula;
import org.springframework.data.domain.Persistable;

@Entity
@Table(name = "oauth_tokens")
class OAuthTokenEntity implements Persistable<OAuthTokenId> {

	@EmbeddedId
	private OAuthTokenId id;

	@Enumerated(EnumType.STRING)
	@Column(name = "status", nullable = false, length = 24)
	private OAuthTokenRecord.Status status;

	@Column(name = "key_id", nullable = false, length = 64)
	private String keyId;

	@Column(name = "access_token_iv", nullable = false)
	private byte[] accessTokenIv;

	@Column(name = "access_token_ct", nullable = false)
	private byte[] accessTokenCt;

	@Column(name = "refresh_token_iv")
	private byte[] refreshTokenIv;

	@Column(name = "refresh_token_ct")
	private byte[] refreshTokenCt;

	@Column(name = "token_type", nullable = false, length = 32)
	private String tokenType;

	@Column(name = "scopes", columnDefinition = "text")
	private String scopes;

	@Column(name = "access_token_expires_at", nullable = false)
	private Instant accessTokenExpiresAt;

	@Column(name = "refresh_token_expires_at")
	private Instant refreshTokenExpiresAt;

	@Column(name = "last_error_code", length = 128)
	private String lastErrorCode;

	@Column(name = "version", nullable = false)
	private long version;

	@Column(name = "updated_at", nullable = false)
	private Instant updatedAt;

	@Column(name = "last_refreshed_at", nullable = false)
	private Instant lastRefreshedAt;

	@Column(name = "consecutive_refresh_failures", nullable = false)
	private int consecutiveRefreshFailures;

	@Column(name = "refresh_lease_owner", length = 64)
	private String refreshLeaseOwner;

	@Column(name = "refresh_lease_until")
	private Instant refreshLeaseUntil;

	@Formula("(refresh_token_iv IS NOT NULL AND octet_length(refresh_token_iv) > 0 AND refresh_token_ct IS NOT NULL AND octet_length(refresh_token_ct) > 0)")
	private boolean hasRefreshToken;

	@Transient
	private boolean newEntity;

	protected OAuthTokenEntity() {
	}

	static OAuthTokenEntity createInitial(OAuthTokenRecord record, Instant now) {
		Objects.requireNonNull(record, "record must not be null");
		OAuthTokenEntity entity = new OAuthTokenEntity();
		entity.id = new OAuthTokenId(record.ownerId(), record.serviceId());
		entity.applyInitialFields(record, now);
		entity.version = 0L;
		entity.newEntity = true;
		return entity;
	}

	void overwriteWithInitialToken(OAuthTokenRecord record, Instant now) {
		applyInitialFields(record, now);
		this.version = this.version + 1L;
	}

	private void applyInitialFields(OAuthTokenRecord record, Instant now) {
		this.status = OAuthTokenRecord.Status.ACTIVE;
		this.keyId = record.keyId();
		this.accessTokenIv = record.accessTokenIv();
		this.accessTokenCt = record.accessTokenCt();
		this.refreshTokenIv = record.refreshTokenIv();
		this.refreshTokenCt = record.refreshTokenCt();
		this.tokenType = record.tokenType();
		this.scopes = record.scopes();
		this.accessTokenExpiresAt = record.accessTokenExpiresAt();
		this.refreshTokenExpiresAt = record.refreshTokenExpiresAt();
		this.lastErrorCode = null;
		this.lastRefreshedAt = now;
		this.consecutiveRefreshFailures = 0;
		this.refreshLeaseOwner = null;
		this.refreshLeaseUntil = null;
		this.updatedAt = now;
	}

	OAuthTokenRecord toRecord() {
		return new OAuthTokenRecord(id.getOwnerId(), id.getServiceId(), status, keyId, accessTokenIv, accessTokenCt,
				refreshTokenIv, refreshTokenCt, tokenType, scopes, accessTokenExpiresAt, refreshTokenExpiresAt,
				lastErrorCode, version, updatedAt);
	}

	@Override
	public OAuthTokenId getId() {
		return id;
	}

	@Override
	public boolean isNew() {
		return newEntity;
	}

	@PostLoad
	@PostPersist
	void markNotNew() {
		this.newEntity = false;
	}

}
