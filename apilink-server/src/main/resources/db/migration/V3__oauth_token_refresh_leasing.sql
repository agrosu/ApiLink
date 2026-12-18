ALTER TABLE oauth_tokens
    ADD COLUMN refresh_lease_owner          VARCHAR(64),
    ADD COLUMN refresh_lease_until          TIMESTAMPTZ,
    ADD COLUMN consecutive_refresh_failures INT         NOT NULL DEFAULT 0,
    ADD COLUMN last_refreshed_at            TIMESTAMPTZ NOT NULL DEFAULT now();

UPDATE oauth_tokens SET last_refreshed_at = updated_at;
