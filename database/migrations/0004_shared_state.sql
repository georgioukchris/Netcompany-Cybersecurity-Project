-- Shared short-lived state (STATE_BACKEND=postgres, backend/state.py): pending MFA sign-ins, Safe Redirect
-- hand-offs (prompt encrypted by the app), rate limits, alert de-duplication. UNLOGGED: not in the WAL and
-- left out of backups; losing it in a crash only means signing in / redirecting again.
CREATE UNLOGGED TABLE IF NOT EXISTS state_kv (
    ns          VARCHAR(40)  NOT NULL,
    key         VARCHAR(200) NOT NULL,
    value       JSONB        NOT NULL,
    expires_at  TIMESTAMPTZ  NOT NULL,
    PRIMARY KEY (ns, key)
);
CREATE INDEX IF NOT EXISTS idx_state_kv_expires ON state_kv (expires_at);
CREATE UNLOGGED TABLE IF NOT EXISTS state_hits (
    ns   VARCHAR(40)  NOT NULL,
    key  VARCHAR(300) NOT NULL,
    at   TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_state_hits_key ON state_hits (ns, key, at);

-- Durable outbox: things to deliver (alerts) survive a restart and are retried with back-off; any worker
-- or container may deliver (SELECT ... FOR UPDATE SKIP LOCKED). Metadata only, as everywhere.
CREATE TABLE IF NOT EXISTS outbox (
    id               BIGSERIAL    PRIMARY KEY,
    topic            VARCHAR(40)  NOT NULL,
    payload          JSONB        NOT NULL,
    created_at       TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    attempts         INT          NOT NULL DEFAULT 0,
    next_attempt_at  TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    delivered_at     TIMESTAMPTZ,
    failed_at        TIMESTAMPTZ,
    last_error       VARCHAR(80)
);
CREATE INDEX IF NOT EXISTS idx_outbox_due ON outbox (next_attempt_at) WHERE delivered_at IS NULL AND failed_at IS NULL;
