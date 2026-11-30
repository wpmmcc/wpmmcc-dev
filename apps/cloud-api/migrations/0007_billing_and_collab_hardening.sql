-- R-10 / R-11 / S1: Legacy cumulative refund key normalization, multi-order legacy unlink, and deleted owner collab key revocation

-- R-11: Normalize legacy unprefixed cumulative Stripe charge.refunded keys (`stripe_evt:*` / `stripe_ch:*`)
-- to canonical `stripe_cum:` prefix (removing collisions first to avoid PK violation).
DELETE FROM billing_refund_events
WHERE (refund_key LIKE 'stripe_evt:%' OR refund_key LIKE 'stripe_ch:%')
  AND EXISTS (
      SELECT 1
      FROM billing_refund_events e2
      WHERE e2.refund_key = 'stripe_cum:' || billing_refund_events.refund_key
  );

UPDATE billing_refund_events
SET refund_key = 'stripe_cum:' || refund_key
WHERE refund_key LIKE 'stripe_evt:%' OR refund_key LIKE 'stripe_ch:%';

-- R-10: Unlink over-bound legacy membership grants so multi-order users deduct strictly 365d / 1TB per refunded order.
UPDATE membership_grants
SET order_id = NULL
WHERE grant_id LIKE 'mgr_legacy_%'
  AND order_id IS NOT NULL
  AND (
      SELECT COUNT(*)
      FROM billing_orders o
      WHERE o.user_id = membership_grants.user_id
        AND o.sku = 'membership_annual_15usd'
        AND o.status IN ('paid', 'refund_pending')
        AND NOT EXISTS (
            SELECT 1 FROM membership_grants g2
            WHERE g2.order_id = o.order_id
              AND g2.grant_id NOT LIKE 'mgr_legacy_%'
        )
  ) > 1;

-- R-10: Unlink over-bound legacy top-up batches so multi-order users deduct strictly 1TB per refunded order.
UPDATE quota_topup_batches
SET order_id = NULL
WHERE batch_id LIKE 'bat_legacy_%'
  AND order_id IS NOT NULL
  AND (
      initial_bytes > 1099511627776
      OR remaining_bytes > 1099511627776
      OR (
          SELECT COUNT(*)
          FROM billing_orders o
          WHERE o.user_id = quota_topup_batches.user_id
            AND o.sku = 'relay_topup_1tb_3usd'
            AND o.status IN ('paid', 'refund_pending')
            AND NOT EXISTS (
                SELECT 1 FROM quota_topup_batches b2
                WHERE b2.order_id = o.order_id
                  AND b2.batch_id NOT LIKE 'bat_legacy_%'
            )
      ) > 1
  );

-- S1: Idempotently bump key_epoch and clear stale device public_key_b64/node_id for any already-deleted shared project owners.
UPDATE shared_projects
SET key_epoch = key_epoch + 1
WHERE id IN (
    SELECT spm.shared_project_id
    FROM shared_project_members spm
    JOIN users u ON u.id = spm.user_id
    WHERE u.status = 'deleted'
      AND (spm.public_key_b64 IS NOT NULL OR spm.node_id != '')
);

UPDATE shared_project_members
SET public_key_b64 = NULL,
    node_id = '',
    direct_addrs_json = '[]',
    workspace_manifest_blake3 = NULL
WHERE user_id IN (SELECT id FROM users WHERE status = 'deleted')
  AND (public_key_b64 IS NOT NULL OR node_id != '');
