-- Tamper-evident audit ledger: one append-only chain for account, security-policy and incident actions.
-- Each entry stores the SHA-256 of the previous entry, so changing or deleting an entry breaks the chain;
-- checkpoints (optionally Ed25519-signed, and copied to the SIEM) also expose a cut-off tail.
-- People appear only as keyed pseudonyms (HMAC), never as e-mail addresses: GDPR erasure needs no edit here.
CREATE TABLE IF NOT EXISTS audit_ledger (
    seq         BIGSERIAL    PRIMARY KEY,
    at          TIMESTAMPTZ  NOT NULL,
    kind        VARCHAR(20)  NOT NULL,
    action      VARCHAR(40)  NOT NULL,
    actor_ref   VARCHAR(40)  NOT NULL,
    target_ref  VARCHAR(140) NOT NULL DEFAULT '',
    prev_hash   CHAR(64)     NOT NULL,
    hash        CHAR(64)     NOT NULL UNIQUE
);
CREATE TABLE IF NOT EXISTS audit_checkpoints (
    seq         BIGINT       PRIMARY KEY,
    hash        CHAR(64)     NOT NULL,
    at          TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    signature   VARCHAR(120)
);
