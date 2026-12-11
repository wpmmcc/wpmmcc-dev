-- 0020: organizations as $0 shared containers; seat billing unchanged.
-- Shared projects may belong to an org; templates gain visibility=org;
-- org skills / env bindings / staging targets / p2p expose tickets.

CREATE TABLE IF NOT EXISTS organizations (
    id              TEXT PRIMARY KEY,
    slug            TEXT NOT NULL UNIQUE,
    name            TEXT NOT NULL,
    owner_user_id   TEXT NOT NULL REFERENCES users(id),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS org_members (
    org_id          TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    user_id         TEXT NOT NULL REFERENCES users(id),
    role            TEXT NOT NULL CHECK (role IN ('owner', 'admin', 'member', 'guest')),
    joined_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (org_id, user_id)
);
CREATE INDEX IF NOT EXISTS idx_org_members_user ON org_members (user_id);

CREATE TABLE IF NOT EXISTS org_invitations (
    id              TEXT PRIMARY KEY,
    org_id          TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    inviter_user_id TEXT NOT NULL REFERENCES users(id),
    invitee_user_id TEXT NOT NULL REFERENCES users(id),
    invitee_email   TEXT NOT NULL,
    role            TEXT NOT NULL DEFAULT 'member'
                    CHECK (role IN ('admin', 'member', 'guest')),
    token_hash      TEXT NOT NULL UNIQUE,
    status          TEXT NOT NULL
                    CHECK (status IN ('pending', 'accepted', 'declined', 'revoked', 'expired')),
    expires_at      TIMESTAMPTZ NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    responded_at    TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_org_inv_org_status
    ON org_invitations (org_id, status, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_org_inv_invitee_status
    ON org_invitations (invitee_user_id, status, expires_at);

ALTER TABLE shared_projects
    ADD COLUMN IF NOT EXISTS org_id TEXT REFERENCES organizations(id);
CREATE INDEX IF NOT EXISTS idx_shared_projects_org
    ON shared_projects (org_id) WHERE org_id IS NOT NULL;

-- Expand template visibility to include org-scoped packages.
ALTER TABLE templates DROP CONSTRAINT IF EXISTS templates_visibility_check;
ALTER TABLE templates
    ADD CONSTRAINT templates_visibility_check
    CHECK (visibility IN ('free_public', 'designated_paid', 'org'));
ALTER TABLE templates ADD COLUMN IF NOT EXISTS org_id TEXT REFERENCES organizations(id);
CREATE INDEX IF NOT EXISTS idx_templates_org
    ON templates (org_id) WHERE org_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS org_skills (
    id              TEXT PRIMARY KEY,
    org_id          TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    slug            TEXT NOT NULL,
    name            TEXT NOT NULL,
    description     TEXT NOT NULL DEFAULT '',
    version         TEXT NOT NULL,
    package_sha256  TEXT NOT NULL,
    signature_b64   TEXT NOT NULL DEFAULT '',
    file_path       TEXT NOT NULL,
    publisher_user_id TEXT NOT NULL REFERENCES users(id),
    status          TEXT NOT NULL DEFAULT 'active'
                    CHECK (status IN ('active', 'deleted')),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (org_id, slug, version)
);
CREATE INDEX IF NOT EXISTS idx_org_skills_org ON org_skills (org_id, status);

CREATE TABLE IF NOT EXISTS org_env_bindings (
    id              TEXT PRIMARY KEY,
    org_id          TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name            TEXT NOT NULL,
    env_type        TEXT NOT NULL
                    CHECK (env_type IN ('postgres', 'redis', 'http', 'other')),
    connection_hint TEXT NOT NULL DEFAULT '',
    keyring_key_names_json TEXT NOT NULL DEFAULT '[]',
    created_by      TEXT NOT NULL REFERENCES users(id),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (org_id, name)
);

CREATE TABLE IF NOT EXISTS org_remote_targets (
    id              TEXT PRIMARY KEY,
    org_id          TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name            TEXT NOT NULL,
    host_hint       TEXT NOT NULL DEFAULT '',
    broker_endpoint TEXT NOT NULL DEFAULT '',
    notes           TEXT NOT NULL DEFAULT '',
    created_by      TEXT NOT NULL REFERENCES users(id),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (org_id, name)
);

CREATE TABLE IF NOT EXISTS org_p2p_expose_tickets (
    id                  TEXT PRIMARY KEY,
    org_id              TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    shared_project_id   TEXT NOT NULL REFERENCES shared_projects(id) ON DELETE CASCADE,
    service_name        TEXT NOT NULL,
    created_by          TEXT NOT NULL REFERENCES users(id),
    expires_at          TIMESTAMPTZ NOT NULL,
    revoked_at          TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_org_p2p_expose_active
    ON org_p2p_expose_tickets (org_id, shared_project_id, expires_at)
    WHERE revoked_at IS NULL;
