-- Stage 3 M3A: Collaborator invitations, multi-admin RBAC, shared rate limiting, email outbox.

CREATE TABLE IF NOT EXISTS shared_project_invitations (
    id                TEXT PRIMARY KEY,
    shared_project_id TEXT NOT NULL REFERENCES shared_projects(id),
    inviter_user_id   TEXT NOT NULL REFERENCES users(id),
    invitee_user_id   TEXT NOT NULL REFERENCES users(id),
    invitee_email     TEXT NOT NULL,
    token_hash        TEXT NOT NULL UNIQUE,
    status            TEXT NOT NULL CHECK (status IN ('pending', 'accepted', 'revoked', 'expired')),
    expires_at        TIMESTAMPTZ NOT NULL,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    responded_at      TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_shr_inv_project_status
    ON shared_project_invitations (shared_project_id, status, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_shr_inv_invitee_status
    ON shared_project_invitations (invitee_user_id, status, expires_at);

CREATE TABLE IF NOT EXISTS admin_users (
    id            TEXT PRIMARY KEY,
    email         TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role          TEXT NOT NULL CHECK (role IN ('super_admin', 'billing_admin', 'template_reviewer')),
    totp_secret   TEXT,
    status        TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS admin_sessions (
    token_hash    TEXT PRIMARY KEY,
    admin_user_id TEXT NOT NULL REFERENCES admin_users(id),
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at    TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_admin_sessions_user
    ON admin_sessions (admin_user_id, expires_at);

CREATE TABLE IF NOT EXISTS rate_limit_buckets (
    bucket_key      TEXT PRIMARY KEY,
    window_start_ms BIGINT NOT NULL,
    current_count   INTEGER NOT NULL DEFAULT 0,
    prev_count      INTEGER NOT NULL DEFAULT 0,
    updated_at_ms   BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_rate_limit_buckets_updated
    ON rate_limit_buckets (updated_at_ms);

CREATE TABLE IF NOT EXISTS email_outbox (
    id                  TEXT PRIMARY KEY,
    idempotency_key     TEXT NOT NULL UNIQUE,
    user_id             TEXT,
    to_email            TEXT NOT NULL,
    from_email          TEXT NOT NULL,
    subject             TEXT NOT NULL,
    html_body           TEXT NOT NULL,
    category            TEXT NOT NULL,
    status              TEXT NOT NULL CHECK (status IN ('pending', 'sent', 'failed')),
    attempt_count       INTEGER NOT NULL DEFAULT 0,
    max_attempts        INTEGER NOT NULL DEFAULT 5,
    next_attempt_at     TIMESTAMPTZ NOT NULL,
    last_error          TEXT NOT NULL DEFAULT '',
    provider_message_id TEXT,
    sent_at             TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_email_outbox_due
    ON email_outbox (status, next_attempt_at, created_at);
