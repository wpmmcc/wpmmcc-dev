-- Track 1D + Track 1C (K03, K29, K30/B5, N-02):
-- 1) Grant webhook replay-protection nonces (K03)
-- 2) PKCE single-use 60s desktop auth exchange codes (K30/B5)
-- 3) Shared project invitation 'declined' status support (K29)
-- 4) Relay reservation persistent ledger_id + monotonic fencing_epoch columns (N-02)

CREATE TABLE IF NOT EXISTS grant_webhook_nonces (
    nonce       TEXT PRIMARY KEY,
    template_id TEXT NOT NULL,
    expires_at  BIGINT NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_grant_webhook_nonces_exp
    ON grant_webhook_nonces (expires_at);

CREATE TABLE IF NOT EXISTS auth_exchange_codes (
    code_hash      TEXT PRIMARY KEY,
    user_id        TEXT NOT NULL REFERENCES users(id),
    code_challenge TEXT,
    manual_mode    BOOLEAN NOT NULL DEFAULT FALSE,
    device_name    TEXT NOT NULL DEFAULT '',
    expires_at     TIMESTAMPTZ NOT NULL,
    consumed_at    TIMESTAMPTZ,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_auth_exchange_codes_user
    ON auth_exchange_codes (user_id, expires_at);

DO $$
DECLARE
    cname TEXT;
BEGIN
    FOR cname IN
        SELECT conname
        FROM pg_constraint
        WHERE conrelid = 'shared_project_invitations'::regclass
          AND contype = 'c'
          AND pg_get_constraintdef(oid) ILIKE '%status%'
    LOOP
        EXECUTE format('ALTER TABLE shared_project_invitations DROP CONSTRAINT IF EXISTS %I', cname);
    END LOOP;
END $$;

ALTER TABLE shared_project_invitations
    ADD CONSTRAINT shared_project_invitations_status_check
    CHECK (status IN ('pending', 'accepted', 'declined', 'revoked', 'expired'));

ALTER TABLE relay_quota_reservations ADD COLUMN IF NOT EXISTS claimed_ledger_id TEXT;
ALTER TABLE relay_quota_reservations ADD COLUMN IF NOT EXISTS claimed_fencing_epoch BIGINT;
