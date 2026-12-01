-- Policy as data: versioned DLP rules (draft -> canary for some teams -> active -> retired), per-team
-- overrides, and the version that decided each incident. Without an active version the catalogue
-- defaults (backend/datatypes.py) apply.
CREATE TABLE IF NOT EXISTS policy_versions (
    id              SERIAL       PRIMARY KEY,
    state           VARCHAR(10)  NOT NULL DEFAULT 'draft'
                    CHECK (state IN ('draft', 'canary', 'active', 'retired')),
    rules           JSONB        NOT NULL,
    team_overrides  JSONB        NOT NULL DEFAULT '{}'::jsonb,
    canary_teams    JSONB        NOT NULL DEFAULT '[]'::jsonb,
    fingerprint     CHAR(16)     NOT NULL,
    note            VARCHAR(300),
    created_by      VARCHAR(254) NOT NULL,
    created_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    activated_at    TIMESTAMPTZ
);
-- At most one active and one canary version at a time.
CREATE UNIQUE INDEX IF NOT EXISTS uq_policy_versions_active ON policy_versions (state) WHERE state IN ('active', 'canary');
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS policy_version VARCHAR(40);
