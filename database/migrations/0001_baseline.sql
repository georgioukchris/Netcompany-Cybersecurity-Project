-- Baseline: the whole schema as of 2.7.0 (formerly database/init.sql). Idempotent, so an existing
-- database created by init.sql is adopted as is. NEVER edit an applied migration (its checksum is
-- recorded): a schema change is a new file NNNN_short_name.sql in this folder.

-- AI Shield schema. Safe to run on every startup; existing volumes are upgraded.
CREATE TABLE IF NOT EXISTS incidents (
    id          BIGSERIAL PRIMARY KEY,
    user_id     VARCHAR(100) NOT NULL,
    tool_name   VARCHAR(100) NOT NULL,
    action      VARCHAR(16)  NOT NULL CHECK (action IN ('ALLOW', 'REDACT', 'PSEUDONYMIZE', 'WARN', 'BLOCK')),
    risk        VARCHAR(10)  NOT NULL CHECK (risk IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    findings    JSONB        NOT NULL DEFAULT '[]'::jsonb,
    created_at  TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_incidents_created_at ON incidents (created_at DESC);

-- Upgrade existing volumes: allow the PSEUDONYMIZE action (reversible privacy engine).
ALTER TABLE incidents ALTER COLUMN action TYPE VARCHAR(16);
ALTER TABLE incidents DROP CONSTRAINT IF EXISTS incidents_action_check;
ALTER TABLE incidents ADD CONSTRAINT incidents_action_check
    CHECK (action IN ('ALLOW', 'REDACT', 'PSEUDONYMIZE', 'WARN', 'BLOCK'));

-- Incident Investigation Center: workflow state per incident + activity log.
-- AUTO_CLOSED = a clean ALLOW scan with no findings (nothing to investigate).
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS status VARCHAR(16) NOT NULL DEFAULT 'OPEN';
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS assigned_to VARCHAR(60);
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS resolution_category VARCHAR(40);
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS resolution_note VARCHAR(1000);
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS status_updated_at TIMESTAMPTZ;
ALTER TABLE incidents DROP CONSTRAINT IF EXISTS incidents_status_check;
ALTER TABLE incidents ADD CONSTRAINT incidents_status_check
    CHECK (status IN ('OPEN', 'ACKNOWLEDGED', 'INVESTIGATING', 'RESOLVED', 'AUTO_CLOSED'));
UPDATE incidents SET status = 'AUTO_CLOSED'
    WHERE status = 'OPEN' AND action = 'ALLOW' AND findings = '[]'::jsonb;
CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents (status, created_at DESC);
-- Which browser-extension install reported it (NULL: Secure AI Chat / dashboard), so an admin can
-- revoke that install from the incident. Kept when the install row is purged (SET NULL).
-- Admin Console search (database._SEARCH_SQL): finding types (jsonpath @?) and text search on the source.
CREATE INDEX IF NOT EXISTS idx_incidents_findings ON incidents USING GIN (findings jsonb_path_ops);
CREATE EXTENSION IF NOT EXISTS pg_trgm;
CREATE INDEX IF NOT EXISTS idx_incidents_user_trgm ON incidents USING GIN (user_id gin_trgm_ops);

-- DLP WARN: the user confirmed the warning and the prompt was sent (NULL = not applicable / not confirmed).
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS user_confirmed_at TIMESTAMPTZ;
-- What was inspected: a typed prompt ('text') or an attached PDF ('pdf'). Never the file name or content.
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS content_type VARCHAR(8) NOT NULL DEFAULT 'text';
ALTER TABLE incidents DROP CONSTRAINT IF EXISTS incidents_content_type_check;
ALTER TABLE incidents ADD CONSTRAINT incidents_content_type_check
    CHECK (content_type IN ('text', 'pdf', 'image', 'office', 'data', 'file'));
-- Clean or low-risk scans (ALLOW) need no investigation.
UPDATE incidents SET status = 'AUTO_CLOSED' WHERE status = 'OPEN' AND action = 'ALLOW';

-- Who changed what and why. Never contains prompt text or matched values.
CREATE TABLE IF NOT EXISTS incident_activity (
    id           BIGSERIAL PRIMARY KEY,
    incident_id  BIGINT       NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    action       VARCHAR(16)  NOT NULL CHECK (action IN ('ACKNOWLEDGE', 'INVESTIGATE', 'RESOLVE')),
    analyst      VARCHAR(60)  NOT NULL,
    from_status  VARCHAR(16)  NOT NULL,
    to_status    VARCHAR(16)  NOT NULL,
    note         VARCHAR(1000),
    created_at   TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_incident_activity_incident ON incident_activity (incident_id, created_at);

-- Shadow AI registry. Status values are company policy decisions, not vendor trust claims.
CREATE TABLE IF NOT EXISTS shadow_ai_tools (
    id              BIGSERIAL PRIMARY KEY,
    provider_key    VARCHAR(80) NOT NULL,
    provider_name   VARCHAR(120) NOT NULL,
    domain          VARCHAR(255) NOT NULL UNIQUE,
    category        VARCHAR(80) NOT NULL DEFAULT 'AI assistant',
    status          VARCHAR(12) NOT NULL DEFAULT 'UNAPPROVED'
                    CHECK (status IN ('APPROVED', 'UNAPPROVED', 'REVIEW')),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_shadow_ai_tools_provider ON shadow_ai_tools(provider_key);

-- Privacy-minimised events: domain and team code only. No URL path, page title,
-- prompt text, form contents, cookies, or employee identity are stored.
CREATE TABLE IF NOT EXISTS shadow_ai_events (
    id                  BIGSERIAL PRIMARY KEY,
    tool_id             BIGINT NOT NULL REFERENCES shadow_ai_tools(id) ON DELETE RESTRICT,
    event_type          VARCHAR(30) NOT NULL DEFAULT 'domain_visit',
    source              VARCHAR(30) NOT NULL DEFAULT 'browser-extension',
    install_id_hash     CHAR(64) NOT NULL,
    team_label          VARCHAR(40) NOT NULL DEFAULT 'Unassigned',
    status_at_time      VARCHAR(12) NOT NULL
                        CHECK (status_at_time IN ('APPROVED', 'UNAPPROVED', 'REVIEW')),
    observed_at         TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_shadow_ai_events_observed ON shadow_ai_events(observed_at DESC);
CREATE INDEX IF NOT EXISTS idx_shadow_ai_events_install ON shadow_ai_events(install_id_hash, observed_at DESC);

-- Starter catalog for the hackathon demo. Adjust these statuses to match the
-- organisation's actual AI policy before any real deployment.
-- Supported AI services: ChatGPT, Gemini, Claude (+ Copilot, Perplexity, DeepSeek, Mistral as UNAPPROVED shadow AI).
-- Upgrade existing volumes: remove any other provider (and its discovery events) first.
DELETE FROM shadow_ai_events WHERE tool_id IN
    (SELECT id FROM shadow_ai_tools WHERE provider_key NOT IN ('chatgpt', 'gemini', 'claude', 'copilot', 'perplexity', 'deepseek', 'mistral'));
DELETE FROM shadow_ai_tools WHERE provider_key NOT IN ('chatgpt', 'gemini', 'claude', 'copilot', 'perplexity', 'deepseek', 'mistral');
ALTER TABLE shadow_ai_tools DROP CONSTRAINT IF EXISTS shadow_ai_tools_provider_check;
ALTER TABLE shadow_ai_tools ADD CONSTRAINT shadow_ai_tools_provider_check
    CHECK (provider_key IN ('chatgpt', 'gemini', 'claude', 'copilot', 'perplexity', 'deepseek', 'mistral'));

INSERT INTO shadow_ai_tools (provider_key, provider_name, domain, category, status) VALUES
 ('chatgpt', 'ChatGPT', 'chatgpt.com', 'General-purpose assistant', 'APPROVED'),
 ('chatgpt', 'ChatGPT', 'chat.openai.com', 'General-purpose assistant', 'APPROVED'),
 ('gemini', 'Google Gemini', 'gemini.google.com', 'General-purpose assistant', 'APPROVED'),
 ('claude', 'Claude', 'claude.ai', 'General-purpose assistant', 'REVIEW'),
 ('copilot', 'Microsoft Copilot', 'copilot.microsoft.com', 'General-purpose assistant', 'UNAPPROVED'),
 ('perplexity', 'Perplexity', 'perplexity.ai', 'AI search assistant', 'UNAPPROVED'),
 ('deepseek', 'DeepSeek', 'chat.deepseek.com', 'General-purpose assistant', 'UNAPPROVED'),
 ('mistral', 'Mistral Le Chat', 'chat.mistral.ai', 'General-purpose assistant', 'UNAPPROVED')
ON CONFLICT (domain) DO NOTHING;

-- ============================ NexGuard accounts ============================
-- Users sign in at /login with a password. Passwords are stored only as scrypt hashes;
-- session and reset tokens only as SHA-256 hashes (a database leak reveals no usable token).
-- google_sub: legacy (Google sign-in removed in 2.2.0), unused; kept so old volumes upgrade without data loss.
CREATE TABLE IF NOT EXISTS app_users (
    id             BIGSERIAL PRIMARY KEY,
    email          VARCHAR(254) NOT NULL UNIQUE,
    display_name   VARCHAR(80)  NOT NULL,
    role           VARCHAR(10)  NOT NULL DEFAULT 'user' CHECK (role IN ('user', 'admin')),
    password_hash  VARCHAR(255),
    google_sub     VARCHAR(255) UNIQUE,
    disabled       BOOLEAN      NOT NULL DEFAULT FALSE,
    created_at     TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    last_login_at  TIMESTAMPTZ
);
CREATE TABLE IF NOT EXISTS user_sessions (
    id            BIGSERIAL PRIMARY KEY,
    token_hash    CHAR(64)     NOT NULL UNIQUE,
    user_id       BIGINT       NOT NULL REFERENCES app_users(id) ON DELETE CASCADE,
    created_at    TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    expires_at    TIMESTAMPTZ  NOT NULL,
    last_seen_at  TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_user_sessions_user ON user_sessions (user_id);
CREATE TABLE IF NOT EXISTS password_resets (
    id          BIGSERIAL PRIMARY KEY,
    token_hash  CHAR(64)     NOT NULL UNIQUE,
    user_id     BIGINT       NOT NULL REFERENCES app_users(id) ON DELETE CASCADE,
    created_at  TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    expires_at  TIMESTAMPTZ  NOT NULL,
    used_at     TIMESTAMPTZ
);

-- Two-step sign-in (backend/mfa.py): TOTP secret + last accepted step; recovery codes as SHA-256 only.
CREATE TABLE IF NOT EXISTS user_mfa (
    user_id     BIGINT       PRIMARY KEY REFERENCES app_users(id) ON DELETE CASCADE,
    secret      VARCHAR(255) NOT NULL,          -- AES-GCM ciphertext (crypto_box.py)
    last_step   BIGINT       NOT NULL DEFAULT -1,
    created_at  TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    enabled_at  TIMESTAMPTZ
);
CREATE TABLE IF NOT EXISTS user_mfa_recovery (
    id         BIGSERIAL    PRIMARY KEY,
    user_id    BIGINT       NOT NULL REFERENCES app_users(id) ON DELETE CASCADE,
    code_hash  CHAR(64)     NOT NULL,
    used_at    TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_user_mfa_recovery_user ON user_mfa_recovery (user_id);
ALTER TABLE user_mfa ALTER COLUMN secret TYPE VARCHAR(255);

-- Removed in 2.4.0: the unfinished Google sign-in kept its state here (never used).
DROP TABLE IF EXISTS oauth_states;

-- Upgrade account tables created by older versions (CREATE TABLE IF NOT EXISTS never adds columns;
-- a missing column made /login answer 500).
ALTER TABLE app_users ADD COLUMN IF NOT EXISTS display_name  VARCHAR(80)  NOT NULL DEFAULT '';
ALTER TABLE app_users ADD COLUMN IF NOT EXISTS role          VARCHAR(10)  NOT NULL DEFAULT 'user';
ALTER TABLE app_users ADD COLUMN IF NOT EXISTS password_hash VARCHAR(255);
ALTER TABLE app_users ADD COLUMN IF NOT EXISTS google_sub    VARCHAR(255);
ALTER TABLE app_users ADD COLUMN IF NOT EXISTS disabled      BOOLEAN      NOT NULL DEFAULT FALSE;
ALTER TABLE app_users ADD COLUMN IF NOT EXISTS created_at    TIMESTAMPTZ  NOT NULL DEFAULT NOW();
ALTER TABLE app_users ADD COLUMN IF NOT EXISTS last_login_at TIMESTAMPTZ;
ALTER TABLE app_users ALTER COLUMN password_hash DROP NOT NULL;   -- invited users have no password yet
ALTER TABLE user_sessions ADD COLUMN IF NOT EXISTS created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW();
ALTER TABLE user_sessions ADD COLUMN IF NOT EXISTS last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW();
-- When the sign-in of this session passed the second step (NULL: password only). Admin sessions need it
-- when ADMIN_MFA=required; sessions from before 2.6.0 have NULL and must sign in again.
ALTER TABLE user_sessions ADD COLUMN IF NOT EXISTS mfa_at TIMESTAMPTZ;
ALTER TABLE password_resets ADD COLUMN IF NOT EXISTS created_at TIMESTAMPTZ NOT NULL DEFAULT NOW();
ALTER TABLE password_resets ADD COLUMN IF NOT EXISTS used_at    TIMESTAMPTZ;

-- Invitations from the Admin Console use one-time activation links.
ALTER TABLE password_resets ADD COLUMN IF NOT EXISTS purpose VARCHAR(8) NOT NULL DEFAULT 'reset';
ALTER TABLE password_resets DROP CONSTRAINT IF EXISTS password_resets_purpose_check;
ALTER TABLE password_resets ADD CONSTRAINT password_resets_purpose_check CHECK (purpose IN ('reset', 'invite'));

-- Who created, invited, changed or removed which account (Admin Console → Χρήστες).
CREATE TABLE IF NOT EXISTS account_activity (
    id            BIGSERIAL PRIMARY KEY,
    actor         VARCHAR(254) NOT NULL,
    action        VARCHAR(16)  NOT NULL CHECK (action IN ('CREATE', 'INVITE', 'ACTIVATE', 'ROLE', 'DISABLE', 'ENABLE', 'DELETE', 'RENAME')),
    target_email  VARCHAR(254) NOT NULL,
    detail        VARCHAR(200),
    created_at    TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_account_activity_time ON account_activity (created_at DESC);
ALTER TABLE account_activity DROP CONSTRAINT IF EXISTS account_activity_action_check;
ALTER TABLE account_activity ADD CONSTRAINT account_activity_action_check
    CHECK (action IN ('CREATE', 'INVITE', 'ACTIVATE', 'ROLE', 'DISABLE', 'ENABLE', 'DELETE', 'RENAME', 'MFA', 'PASSWORD', 'EXPORT'));


-- ===================== Per-install extension credentials (no shared token) =====================
-- One-time enrolment codes created by an admin (only the SHA-256 is stored, valid 24 h).
CREATE TABLE IF NOT EXISTS enrollment_codes (
    code_hash    CHAR(64)     PRIMARY KEY,
    team_label   VARCHAR(40)  NOT NULL DEFAULT 'Unassigned',
    created_by   VARCHAR(254) NOT NULL,
    created_at   TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    expires_at   TIMESTAMPTZ  NOT NULL,
    used_at      TIMESTAMPTZ,
    install_id   BIGINT
);
-- Each browser-extension install has its own revocable, expiring, rotatable credential.
CREATE TABLE IF NOT EXISTS extension_installs (
    id                    BIGSERIAL PRIMARY KEY,
    install_uid           VARCHAR(40)  NOT NULL UNIQUE,
    secret_hash           CHAR(64)     NOT NULL,
    previous_secret_hash  CHAR(64),
    team_label            VARCHAR(40)  NOT NULL DEFAULT 'Unassigned',
    label                 VARCHAR(80),
    created_by            VARCHAR(254),
    created_at            TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    last_seen_at          TIMESTAMPTZ,
    expires_at            TIMESTAMPTZ  NOT NULL,
    revoked_at            TIMESTAMPTZ,
    revoked_reason        VARCHAR(120),
    guard_state           VARCHAR(12),
    extension_version     VARCHAR(20)
);
CREATE INDEX IF NOT EXISTS idx_extension_installs_team ON extension_installs (team_label);
-- When the secret was last rotated (short grace window for requests already in flight).
ALTER TABLE extension_installs ADD COLUMN IF NOT EXISTS rotated_at TIMESTAMPTZ;

-- Every change of security policy / credentials: who, what, when. Never values or prompts.
CREATE TABLE IF NOT EXISTS security_policy_audit (
    id          BIGSERIAL PRIMARY KEY,
    actor       VARCHAR(254) NOT NULL,
    action      VARCHAR(40)  NOT NULL,
    target      VARCHAR(120) NOT NULL,
    detail      VARCHAR(300),
    created_at  TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_security_policy_audit_time ON security_policy_audit (created_at DESC);

-- Honeytokens: decoy values planted in confidential documents (backend/honeytokens.py).
-- Only a keyed digest (HMAC-SHA256) and a short hint are stored, never the value.
CREATE TABLE IF NOT EXISTS app_secrets (
    name        VARCHAR(60)  PRIMARY KEY,
    value       TEXT         NOT NULL,
    created_at  TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS honeytokens (
    id            SERIAL       PRIMARY KEY,
    token_type    VARCHAR(30)  NOT NULL CHECK (token_type IN ('AFM', 'IBAN', 'CREDIT_CARD', 'EMAIL', 'API_SECRET')),
    label         VARCHAR(120) NOT NULL,
    value_digest  CHAR(64)     NOT NULL UNIQUE,
    value_hint    VARCHAR(60)  NOT NULL,
    created_by    VARCHAR(255) NOT NULL,
    created_at    TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    revoked_at    TIMESTAMPTZ
);
CREATE TABLE IF NOT EXISTS honeytoken_hits (
    id             BIGSERIAL    PRIMARY KEY,
    honeytoken_id  INT          NOT NULL REFERENCES honeytokens(id) ON DELETE CASCADE,
    incident_id    BIGINT       REFERENCES incidents(id) ON DELETE SET NULL,
    provider       VARCHAR(80),
    source         VARCHAR(255),
    observed_at    TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_honeytoken_hits_token ON honeytoken_hits (honeytoken_id, observed_at DESC);
CREATE INDEX IF NOT EXISTS idx_honeytoken_hits_incident ON honeytoken_hits (incident_id);

-- Safe Redirect (backend/handoffs.py): metadata only; the prompt itself stays in memory for 2 minutes.
CREATE TABLE IF NOT EXISTS safe_handoffs (
    id            BIGSERIAL    PRIMARY KEY,
    provider_key  VARCHAR(80)  NOT NULL,
    team_label    VARCHAR(40),
    install_id    INT,
    created_at    TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    redeemed_at   TIMESTAMPTZ,
    redeemed_by   INT          REFERENCES app_users(id) ON DELETE SET NULL
);
CREATE INDEX IF NOT EXISTS idx_safe_handoffs_created ON safe_handoffs (created_at DESC);

-- 2.7.0: incidents remember the reporting extension install.
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS install_id BIGINT;
ALTER TABLE incidents DROP CONSTRAINT IF EXISTS incidents_install_fk;
ALTER TABLE incidents ADD CONSTRAINT incidents_install_fk FOREIGN KEY (install_id)
    REFERENCES extension_installs(id) ON DELETE SET NULL;
CREATE INDEX IF NOT EXISTS idx_incidents_install ON incidents (install_id) WHERE install_id IS NOT NULL;
-- 2.7.0: the analyst of an incident action is stored by e-mail (unambiguous; GDPR erasure finds it).
ALTER TABLE incidents ALTER COLUMN assigned_to TYPE VARCHAR(254);
ALTER TABLE incident_activity ALTER COLUMN analyst TYPE VARCHAR(254);
