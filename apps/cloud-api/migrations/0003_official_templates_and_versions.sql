-- Official Templates, Metadata Extensions, Multi-Version History & System Owner Seed

ALTER TABLE templates ADD COLUMN IF NOT EXISTS is_official BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE templates ADD COLUMN IF NOT EXISTS category TEXT NOT NULL DEFAULT 'general';
ALTER TABLE templates ADD COLUMN IF NOT EXISTS tags_json TEXT NOT NULL DEFAULT '[]';
ALTER TABLE templates ADD COLUMN IF NOT EXISTS license TEXT NOT NULL DEFAULT 'MIT';
ALTER TABLE templates ADD COLUMN IF NOT EXISTS upstream_url TEXT NOT NULL DEFAULT '';

CREATE TABLE IF NOT EXISTS template_versions (
    id             TEXT PRIMARY KEY,
    template_id    TEXT NOT NULL REFERENCES templates(id),
    version        TEXT NOT NULL,
    file_path      TEXT NOT NULL,
    package_sha256 TEXT NOT NULL,
    changelog      TEXT NOT NULL DEFAULT '',
    created_at     TIMESTAMPTZ NOT NULL,
    UNIQUE (template_id, version)
);
CREATE INDEX IF NOT EXISTS idx_template_versions_tpl ON template_versions (template_id, created_at DESC);

INSERT INTO users (id, email, password_hash, email_verified, status, role, created_at)
VALUES ('usr_official_system', 'official@wpmmcc.dev', '!SYSTEM_LOCKED!', TRUE, 'system', 'admin', NOW())
ON CONFLICT (id) DO NOTHING;
