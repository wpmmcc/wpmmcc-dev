-- ISS-11 / ISS-13 / ISS-14 / ISS-17: Trade Linkage, Refund Channel State Machine, Order-Level Entitlement Ledger & Peer Public Keys

ALTER TABLE billing_orders ADD COLUMN IF NOT EXISTS provider_trade_no TEXT;
ALTER TABLE billing_orders ADD COLUMN IF NOT EXISTS refund_request_id TEXT;
ALTER TABLE billing_orders ADD COLUMN IF NOT EXISTS refund_channel_status TEXT;
ALTER TABLE billing_orders ADD COLUMN IF NOT EXISTS refund_provider_id TEXT;

ALTER TABLE billing_orders DROP CONSTRAINT IF EXISTS billing_orders_status_check;
ALTER TABLE billing_orders ADD CONSTRAINT billing_orders_status_check
    CHECK (status IN ('pending', 'paid', 'refund_pending', 'refunded'));

CREATE INDEX IF NOT EXISTS idx_billing_orders_trade_no
    ON billing_orders (provider_trade_no) WHERE provider_trade_no IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_billing_orders_refund_req
    ON billing_orders (refund_request_id) WHERE refund_request_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS membership_grants (
    grant_id                 TEXT PRIMARY KEY,
    user_id                  TEXT NOT NULL REFERENCES users(id),
    order_id                 TEXT UNIQUE,
    days                     INTEGER NOT NULL,
    included_bytes           BIGINT NOT NULL,
    included_remaining_bytes BIGINT NOT NULL DEFAULT 0,
    status                   TEXT NOT NULL CHECK (status IN ('active', 'revoked')),
    granted_at               TIMESTAMPTZ NOT NULL,
    revoked_at               TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_membership_grants_user
    ON membership_grants (user_id, status, granted_at);

CREATE TABLE IF NOT EXISTS quota_topup_batches (
    batch_id        TEXT PRIMARY KEY,
    user_id         TEXT NOT NULL REFERENCES users(id),
    order_id        TEXT UNIQUE,
    initial_bytes   BIGINT NOT NULL,
    remaining_bytes BIGINT NOT NULL,
    consumed_bytes  BIGINT NOT NULL DEFAULT 0,
    status          TEXT NOT NULL CHECK (status IN ('active', 'revoked')),
    created_at      TIMESTAMPTZ NOT NULL,
    revoked_at      TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_quota_topup_batches_user
    ON quota_topup_batches (user_id, status, created_at);

ALTER TABLE shared_project_members ADD COLUMN IF NOT EXISTS public_key_b64 TEXT;
