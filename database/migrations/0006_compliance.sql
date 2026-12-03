-- Regulatory Compliance Engine (backend/compliance). Every table carries tenant_id and every query of the
-- API filters by it. People are referenced by app_users.id (ON DELETE SET NULL: erasing an account leaves
-- the compliance history, without the person). Legal content (requirements, controls) is NOT stored here:
-- it is versioned data in backend/compliance/catalog; only each tenant's decisions about it are.

CREATE TABLE IF NOT EXISTS compliance_tenants (
    id          SERIAL       PRIMARY KEY,
    slug        VARCHAR(40)  NOT NULL UNIQUE CHECK (slug ~ '^[a-z0-9][a-z0-9-]{1,39}$'),
    name        VARCHAR(120) NOT NULL,
    settings    JSONB        NOT NULL DEFAULT '{}'::jsonb,      -- deadline overrides, retention, enabled optional modules
    created_at  TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);
INSERT INTO compliance_tenants (slug, name) VALUES ('default', 'Οργανισμός') ON CONFLICT (slug) DO NOTHING;

CREATE TABLE IF NOT EXISTS compliance_members (
    tenant_id   INT          NOT NULL REFERENCES compliance_tenants(id) ON DELETE CASCADE,
    user_id     INT          NOT NULL REFERENCES app_users(id) ON DELETE CASCADE,
    role        VARCHAR(24)  NOT NULL CHECK (role IN ('compliance_admin', 'dpo', 'security_officer', 'legal_reviewer',
                                                      'internal_auditor', 'executive_readonly')),
    granted_by  INT          REFERENCES app_users(id) ON DELETE SET NULL,
    granted_at  TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, user_id, role)
);
CREATE INDEX IF NOT EXISTS idx_compliance_members_user ON compliance_members (user_id);

-- Organisation profile (facts for applicability): append-only versions.
CREATE TABLE IF NOT EXISTS compliance_profiles (
    id          SERIAL       PRIMARY KEY,
    tenant_id   INT          NOT NULL REFERENCES compliance_tenants(id) ON DELETE CASCADE,
    version     INT          NOT NULL,
    facts       JSONB        NOT NULL,
    created_by  INT          REFERENCES app_users(id) ON DELETE SET NULL,
    created_at  TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    UNIQUE (tenant_id, version)
);

-- Applicability decisions: the engine proposes, a person decides, another person approves. History kept.
CREATE TABLE IF NOT EXISTS compliance_applicability (
    id              SERIAL       PRIMARY KEY,
    tenant_id       INT          NOT NULL REFERENCES compliance_tenants(id) ON DELETE CASCADE,
    framework       VARCHAR(40)  NOT NULL,
    applicable      BOOLEAN      NOT NULL,
    reasoning       TEXT         NOT NULL CHECK (length(reasoning) BETWEEN 20 AND 8000),
    engine_result   JSONB        NOT NULL,
    profile_version INT,
    state           VARCHAR(10)  NOT NULL DEFAULT 'proposed' CHECK (state IN ('proposed', 'approved', 'rejected')),
    decided_by      INT          REFERENCES app_users(id) ON DELETE SET NULL,
    decided_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    approved_by     INT          REFERENCES app_users(id) ON DELETE SET NULL,
    approved_at     TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_compliance_applicability ON compliance_applicability (tenant_id, framework, id DESC);

-- Review of a catalogue version (regulatory change management): legal content is used as "reviewed" only
-- after an authorised person approved that exact version (checksum).
CREATE TABLE IF NOT EXISTS compliance_catalog_reviews (
    id              SERIAL       PRIMARY KEY,
    tenant_id       INT          NOT NULL REFERENCES compliance_tenants(id) ON DELETE CASCADE,
    framework       VARCHAR(40)  NOT NULL,
    catalog_version VARCHAR(40)  NOT NULL,
    checksum        CHAR(64)     NOT NULL,
    decision        VARCHAR(10)  NOT NULL CHECK (decision IN ('approved', 'rejected')),
    note            VARCHAR(2000),
    reviewed_by     INT          REFERENCES app_users(id) ON DELETE SET NULL,
    reviewed_at     TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_compliance_catalog_reviews ON compliance_catalog_reviews (tenant_id, framework, id DESC);

-- Current status of each requirement per tenant, plus its full history (assessment history).
CREATE TABLE IF NOT EXISTS compliance_requirement_status (
    tenant_id           INT          NOT NULL REFERENCES compliance_tenants(id) ON DELETE CASCADE,
    requirement_id      VARCHAR(60)  NOT NULL,
    status              VARCHAR(20)  NOT NULL CHECK (status IN ('NOT_ASSESSED', 'NOT_APPLICABLE', 'GAP_IDENTIFIED',
                                                                'IN_PROGRESS', 'IMPLEMENTED', 'VERIFIED')),
    requirement_version INT          NOT NULL,
    risk                VARCHAR(10)  CHECK (risk IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    owner_id            INT          REFERENCES app_users(id) ON DELETE SET NULL,
    due_date            DATE,
    note                VARCHAR(4000),
    updated_by          INT          REFERENCES app_users(id) ON DELETE SET NULL,
    updated_at          TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, requirement_id)
);
CREATE TABLE IF NOT EXISTS compliance_status_history (
    id                  BIGSERIAL    PRIMARY KEY,
    tenant_id           INT          NOT NULL REFERENCES compliance_tenants(id) ON DELETE CASCADE,
    requirement_id      VARCHAR(60)  NOT NULL,
    from_status         VARCHAR(20),
    to_status           VARCHAR(20)  NOT NULL,
    requirement_version INT          NOT NULL,
    note                VARCHAR(4000),
    actor_id            INT          REFERENCES app_users(id) ON DELETE SET NULL,
    at                  TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_compliance_status_history ON compliance_status_history (tenant_id, requirement_id, id DESC);

-- Assessment snapshots (dashboard history, reports).
CREATE TABLE IF NOT EXISTS compliance_assessments (
    id          BIGSERIAL    PRIMARY KEY,
    tenant_id   INT          NOT NULL REFERENCES compliance_tenants(id) ON DELETE CASCADE,
    scope       VARCHAR(40)  NOT NULL,              -- framework id or 'unified'
    summary     JSONB        NOT NULL,
    snapshot    JSONB        NOT NULL,
    created_by  INT          REFERENCES app_users(id) ON DELETE SET NULL,
    created_at  TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_compliance_assessments ON compliance_assessments (tenant_id, created_at DESC);

-- Registers and cases of every framework (fields defined by the module's RegisterSpec; personal fields
-- are encrypted by the API before they reach this table).
CREATE TABLE IF NOT EXISTS compliance_records (
    id              BIGSERIAL    PRIMARY KEY,
    tenant_id       INT          NOT NULL REFERENCES compliance_tenants(id) ON DELETE CASCADE,
    register        VARCHAR(40)  NOT NULL,
    data            JSONB        NOT NULL,
    state           VARCHAR(30)  NOT NULL,
    version         INT          NOT NULL DEFAULT 1,
    created_by      INT          REFERENCES app_users(id) ON DELETE SET NULL,
    created_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_by      INT          REFERENCES app_users(id) ON DELETE SET NULL,
    updated_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    retention_until DATE
);
CREATE INDEX IF NOT EXISTS idx_compliance_records ON compliance_records (tenant_id, register, id DESC);
CREATE TABLE IF NOT EXISTS compliance_record_events (
    id          BIGSERIAL    PRIMARY KEY,
    tenant_id   INT          NOT NULL REFERENCES compliance_tenants(id) ON DELETE CASCADE,
    record_id   BIGINT       NOT NULL REFERENCES compliance_records(id) ON DELETE CASCADE,
    action      VARCHAR(20)  NOT NULL,              -- created | updated | transition
    from_state  VARCHAR(30),
    to_state    VARCHAR(30),
    actor_id    INT          REFERENCES app_users(id) ON DELETE SET NULL,
    at          TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_compliance_record_events ON compliance_record_events (tenant_id, record_id, id);

-- Evidence: metadata + immutable, hash-chained versions.
CREATE TABLE IF NOT EXISTS compliance_evidence (
    id              BIGSERIAL    PRIMARY KEY,
    tenant_id       INT          NOT NULL REFERENCES compliance_tenants(id) ON DELETE CASCADE,
    framework       VARCHAR(40)  NOT NULL,
    requirement_id  VARCHAR(60)  NOT NULL,
    control_id      VARCHAR(60),
    evidence_type   VARCHAR(30)  NOT NULL,
    title           VARCHAR(200) NOT NULL,
    current_version INT          NOT NULL DEFAULT 0,
    chain_head      CHAR(64),
    verification    VARCHAR(12)  NOT NULL DEFAULT 'unverified'
                    CHECK (verification IN ('unverified', 'verified', 'rejected')),
    author_id       INT          REFERENCES app_users(id) ON DELETE SET NULL,
    reviewer_id     INT          REFERENCES app_users(id) ON DELETE SET NULL,
    reviewed_at     TIMESTAMPTZ,
    expires_at      DATE,                           -- evidence validity (e.g. yearly review)
    retention_until DATE         NOT NULL,
    created_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_compliance_evidence ON compliance_evidence (tenant_id, requirement_id);
CREATE TABLE IF NOT EXISTS compliance_evidence_versions (
    id              BIGSERIAL    PRIMARY KEY,
    tenant_id       INT          NOT NULL REFERENCES compliance_tenants(id) ON DELETE CASCADE,
    evidence_id     BIGINT       NOT NULL REFERENCES compliance_evidence(id) ON DELETE CASCADE,
    version         INT          NOT NULL,
    body            JSONB        NOT NULL,
    content_hash    CHAR(64)     NOT NULL,
    prev_hash       CHAR(64)     NOT NULL,
    chain_hash      CHAR(64)     NOT NULL,
    created_by      INT          REFERENCES app_users(id) ON DELETE SET NULL,
    created_at      TIMESTAMPTZ  NOT NULL,
    UNIQUE (evidence_id, version)
);

-- Remediation actions.
CREATE TABLE IF NOT EXISTS compliance_remediations (
    id              BIGSERIAL    PRIMARY KEY,
    tenant_id       INT          NOT NULL REFERENCES compliance_tenants(id) ON DELETE CASCADE,
    requirement_id  VARCHAR(60)  NOT NULL,
    title           VARCHAR(200) NOT NULL,
    state           VARCHAR(12)  NOT NULL DEFAULT 'open' CHECK (state IN ('open', 'in_progress', 'done', 'cancelled')),
    risk            VARCHAR(10)  CHECK (risk IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    owner_id        INT          REFERENCES app_users(id) ON DELETE SET NULL,
    due_date        DATE,
    created_by      INT          REFERENCES app_users(id) ON DELETE SET NULL,
    created_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    closed_at       TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_compliance_remediations ON compliance_remediations (tenant_id, state, due_date);
