ALTER TABLE oauth_pending_flows
    DROP CONSTRAINT oauth_pending_flows_pkey,
    DROP CONSTRAINT oauth_pending_flows_launch_ticket_hash_key,
    ALTER COLUMN state_hash DROP NOT NULL,
    ALTER COLUMN browser_binding_hash DROP NOT NULL,
    ADD PRIMARY KEY (launch_ticket_hash);

CREATE UNIQUE INDEX uq_oauth_pending_flows_state_hash
    ON oauth_pending_flows (state_hash)
    WHERE state_hash IS NOT NULL;
