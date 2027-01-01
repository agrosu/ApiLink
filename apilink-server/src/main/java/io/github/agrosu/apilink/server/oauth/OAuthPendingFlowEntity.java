package io.github.agrosu.apilink.server.oauth;

import java.time.Instant;
import java.util.Objects;

import io.github.agrosu.apilink.spi.PendingFlowRecord;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.PostLoad;
import jakarta.persistence.PostPersist;
import jakarta.persistence.Table;
import jakarta.persistence.Transient;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;
import org.springframework.data.domain.Persistable;

@Entity
@Table(name = "oauth_pending_flows")
class OAuthPendingFlowEntity implements Persistable<String> {

	@Id
	@JdbcTypeCode(SqlTypes.CHAR)
	@Column(name = "launch_ticket_hash", nullable = false, length = 64, columnDefinition = "char(64)")
	private String launchTicketHash;

	@JdbcTypeCode(SqlTypes.CHAR)
	@Column(name = "state_hash", length = 64, columnDefinition = "char(64)")
	private String stateHash;

	@Column(name = "owner_id", nullable = false, length = 64)
	private String ownerId;

	@Column(name = "service_id", nullable = false, length = 64)
	private String serviceId;

	@Column(name = "key_id", nullable = false, length = 64)
	private String keyId;

	@Column(name = "pkce_verifier_iv")
	private byte[] pkceVerifierIv;

	@Column(name = "pkce_verifier_ct")
	private byte[] pkceVerifierCt;

	@JdbcTypeCode(SqlTypes.CHAR)
	@Column(name = "browser_binding_hash", length = 64, columnDefinition = "char(64)")
	private String browserBindingHash;

	@Column(name = "launch_consumed_at")
	private Instant launchConsumedAt;

	@Column(name = "expires_at", nullable = false)
	private Instant expiresAt;

	@Column(name = "created_at", nullable = false)
	private Instant createdAt;

	@Transient
	private boolean newEntity;

	protected OAuthPendingFlowEntity() {
	}

	static OAuthPendingFlowEntity createNew(PendingFlowRecord record, Instant now) {
		Objects.requireNonNull(record, "record must not be null");
		OAuthPendingFlowEntity entity = new OAuthPendingFlowEntity();
		entity.launchTicketHash = record.launchTicketHash();
		entity.stateHash = record.stateHash();
		entity.ownerId = record.ownerId();
		entity.serviceId = record.serviceId();
		entity.keyId = record.keyId();
		entity.pkceVerifierIv = record.pkceVerifierIv();
		entity.pkceVerifierCt = record.pkceVerifierCt();
		entity.browserBindingHash = record.browserBindingHash();
		entity.launchConsumedAt = null;
		entity.expiresAt = record.expiresAt();
		entity.createdAt = record.createdAt() != null ? record.createdAt() : now;
		entity.newEntity = true;
		return entity;
	}

	void bindBrowserSession(PendingFlowRecord bound) {
		Objects.requireNonNull(bound, "bound must not be null");
		this.stateHash = bound.stateHash();
		this.keyId = bound.keyId();
		this.pkceVerifierIv = bound.pkceVerifierIv();
		this.pkceVerifierCt = bound.pkceVerifierCt();
		this.browserBindingHash = bound.browserBindingHash();
	}

	PendingFlowRecord toRecord() {
		return new PendingFlowRecord(trimOrNull(stateHash), launchTicketHash.trim(), ownerId, serviceId, keyId,
				pkceVerifierIv, pkceVerifierCt, trimOrNull(browserBindingHash), launchConsumedAt, expiresAt, createdAt);
	}

	private static String trimOrNull(String value) {
		return value == null ? null : value.trim();
	}

	@Override
	public String getId() {
		return launchTicketHash;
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
