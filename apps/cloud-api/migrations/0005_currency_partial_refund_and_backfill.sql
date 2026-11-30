-- R-10 / R-11 / R-13 / R-02 / R-04 / S-04: Multi-Currency Orders, Partial Refund Ledger, Collab Manifest/Epoch & Idempotent Legacy Entitlement Backfill

ALTER TABLE billing_orders ADD COLUMN IF NOT EXISTS currency TEXT NOT NULL DEFAULT 'USD';
ALTER TABLE billing_orders ADD COLUMN IF NOT EXISTS refunded_amount_cents BIGINT NOT NULL DEFAULT 0;

CREATE TABLE IF NOT EXISTS billing_refund_events (
    refund_key   TEXT PRIMARY KEY,
    order_id     TEXT NOT NULL REFERENCES billing_orders(order_id),
    amount_cents BIGINT NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_billing_refund_events_order
    ON billing_refund_events (order_id);

ALTER TABLE shared_project_members ADD COLUMN IF NOT EXISTS workspace_manifest_blake3 TEXT;
ALTER TABLE shared_projects ADD COLUMN IF NOT EXISTS key_epoch INTEGER NOT NULL DEFAULT 1;

-- R-10: Idempotently backfill active legacy memberships that predate `membership_grants`.
INSERT INTO membership_grants (
    grant_id,
    user_id,
    order_id,
    days,
    included_bytes,
    included_remaining_bytes,
    status,
    granted_at,
    revoked_at
)
SELECT
    'mgr_legacy_' || m.user_id,
    m.user_id,
    NULL,
    GREATEST(1, CEIL(EXTRACT(EPOCH FROM (m.expires_at - NOW())) / 86400.0))::INTEGER,
    GREATEST(0, COALESCE(q.included_remaining_bytes, 0)),
    GREATEST(0, COALESCE(q.included_remaining_bytes, 0)),
    'active',
    NOW(),
    NULL
FROM memberships m
LEFT JOIN relay_quotas q ON q.user_id = m.user_id
WHERE m.status = 'active'
  AND m.expires_at > NOW()
  AND NOT EXISTS (
      SELECT 1 FROM membership_grants g WHERE g.user_id = m.user_id
  )
ON CONFLICT (grant_id) DO NOTHING;

-- R-10: Idempotently backfill legacy top-up balances that predate `quota_topup_batches`.
INSERT INTO quota_topup_batches (
    batch_id,
    user_id,
    order_id,
    initial_bytes,
    remaining_bytes,
    consumed_bytes,
    status,
    created_at,
    revoked_at
)
SELECT
    'bat_legacy_' || q.user_id,
    q.user_id,
    NULL,
    q.topup_remaining_bytes,
    q.topup_remaining_bytes,
    0,
    'active',
    NOW(),
    NULL
FROM relay_quotas q
WHERE q.topup_remaining_bytes > 0
  AND NOT EXISTS (
      SELECT 1 FROM quota_topup_batches b WHERE b.user_id = q.user_id
  )
ON CONFLICT (batch_id) DO NOTHING;
