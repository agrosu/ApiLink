CREATE TABLE oauth_tokens (
    owner_id                 VARCHAR(64)  NOT NULL,
    service_id               VARCHAR(64)  NOT NULL,
    status                   VARCHAR(24)  NOT NULL, -- ACTIVE | REAUTH_REQUIRED
    key_id                   VARCHAR(64)  NOT NULL,
    access_token_iv          BYTEA        NOT NULL,
    access_token_ct          BYTEA        NOT NULL,
    refresh_token_iv         BYTEA,
    refresh_token_ct         BYTEA,
    token_type               VARCHAR(32)  NOT NULL DEFAULT 'Bearer',
    scopes                   TEXT,
    access_token_expires_at  TIMESTAMPTZ  NOT NULL,
    refresh_token_expires_at TIMESTAMPTZ,
    last_error_code          VARCHAR(128),
    version                  BIGINT       NOT NULL DEFAULT 0,
    updated_at               TIMESTAMPTZ  NOT NULL DEFAULT now(),
    PRIMARY KEY (owner_id, service_id)
);

CREATE TABLE oauth_pending_flows (
    state_hash               CHAR(64)     PRIMARY KEY, -- SHA-256 hex of state
    launch_ticket_hash       CHAR(64)     NOT NULL UNIQUE,
    owner_id                 VARCHAR(64)  NOT NULL,
    service_id               VARCHAR(64)  NOT NULL,
    key_id                   VARCHAR(64)  NOT NULL,
    pkce_verifier_iv         BYTEA,
    pkce_verifier_ct         BYTEA,
    browser_binding_hash     CHAR(64)     NOT NULL, -- SHA-256 hex of cookie nonce
    launch_consumed_at       TIMESTAMPTZ,
    expires_at               TIMESTAMPTZ  NOT NULL,
    created_at               TIMESTAMPTZ  NOT NULL DEFAULT now()
);

CREATE INDEX idx_oauth_pending_flows_expires_at ON oauth_pending_flows (expires_at);
