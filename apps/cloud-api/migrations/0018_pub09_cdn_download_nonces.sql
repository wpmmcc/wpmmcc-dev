-- PUB-09-CDN: one-time CDN download nonce store; revoke deletes outstanding rows within TTL.
CREATE TABLE IF NOT EXISTS cdn_download_nonces (
    nonce TEXT PRIMARY KEY,
    template_id TEXT NOT NULL,
    version TEXT NOT NULL,
    user_id TEXT NOT NULL DEFAULT '',
    expires_at BIGINT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    consumed_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_cdn_download_nonces_exp
    ON cdn_download_nonces (expires_at);
CREATE INDEX IF NOT EXISTS idx_cdn_download_nonces_grant
    ON cdn_download_nonces (template_id, user_id);
