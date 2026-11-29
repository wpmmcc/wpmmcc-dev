-- Production PostgreSQL Reference Schema for wpmmcc-dev Cloud Control Plane (DOC-04 / DOC-08)

CREATE TABLE IF NOT EXISTS users (
    id              TEXT PRIMARY KEY,
    email           TEXT NOT NULL UNIQUE,
    password_hash   TEXT NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS sessions (
    token           TEXT PRIMARY KEY,
    user_id         TEXT NOT NULL REFERENCES users(id),
    device_id       TEXT NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at      TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS memberships (
    user_id         TEXT PRIMARY KEY REFERENCES users(id),
    status          TEXT NOT NULL CHECK (status IN ('active', 'expired')),
    expires_at      TIMESTAMPTZ NOT NULL,
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS relay_quotas (
    user_id                  TEXT PRIMARY KEY REFERENCES users(id),
    included_remaining_bytes BIGINT NOT NULL DEFAULT 0,
    topup_remaining_bytes    BIGINT NOT NULL DEFAULT 0,
    total_used_bytes         BIGINT NOT NULL DEFAULT 0,
    updated_at               TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS relay_usage_events (
    event_id          TEXT PRIMARY KEY,
    user_id           TEXT NOT NULL REFERENCES users(id),
    shared_project_id TEXT NOT NULL,
    bytes             BIGINT NOT NULL,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS billing_orders (
    order_id        TEXT PRIMARY KEY,
    user_id         TEXT NOT NULL REFERENCES users(id),
    sku             TEXT NOT NULL CHECK (sku IN ('membership_annual_15usd', 'relay_topup_1tb_3usd')),
    amount_cents    INT NOT NULL,
    status          TEXT NOT NULL CHECK (status IN ('pending', 'paid', 'refunded')),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS templates (
    id              TEXT PRIMARY KEY,
    owner_user_id   TEXT NOT NULL REFERENCES users(id),
    slug            TEXT NOT NULL,
    name            TEXT NOT NULL,
    profile         TEXT NOT NULL,
    visibility      TEXT NOT NULL CHECK (visibility IN ('free_public', 'designated_paid')),
    latest_version  TEXT NOT NULL,
    status          TEXT NOT NULL CHECK (status IN ('active', 'suspended', 'deleted')),
    file_path       TEXT NOT NULL,
    package_sha256  TEXT NOT NULL,
    description     TEXT NOT NULL DEFAULT '',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (owner_user_id, slug)
);

CREATE TABLE IF NOT EXISTS template_grants (
    template_id     TEXT NOT NULL REFERENCES templates(id),
    grantee_user_id TEXT NOT NULL REFERENCES users(id),
    grant_source    TEXT NOT NULL CHECK (grant_source IN ('manual', 'csv_batch', 'invite_code', 'webhook')),
    granted_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    revoked_at      TIMESTAMPTZ,
    PRIMARY KEY (template_id, grantee_user_id)
);
CREATE INDEX IF NOT EXISTS idx_grants_user ON template_grants (grantee_user_id) WHERE revoked_at IS NULL;

CREATE TABLE IF NOT EXISTS template_invite_codes (
    code_hash       TEXT PRIMARY KEY,
    template_id     TEXT NOT NULL REFERENCES templates(id),
    max_uses        INT NOT NULL,
    used_count      INT NOT NULL DEFAULT 0,
    expires_at      TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS shared_projects (
    id              TEXT PRIMARY KEY,
    owner_user_id   TEXT NOT NULL REFERENCES users(id),
    name            TEXT NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS shared_project_members (
    shared_project_id TEXT NOT NULL REFERENCES shared_projects(id),
    user_id           TEXT NOT NULL REFERENCES users(id),
    role              TEXT NOT NULL CHECK (role IN ('owner', 'collaborator')),
    node_id           TEXT NOT NULL DEFAULT '',
    direct_addrs_json TEXT NOT NULL DEFAULT '[]',
    last_seen_at      TIMESTAMPTZ,
    PRIMARY KEY (shared_project_id, user_id)
);
