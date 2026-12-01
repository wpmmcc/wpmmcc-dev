-- Appendix R-10: Idempotently reconcile historically corrupted multi-order legacy grants & top-up batches
-- (both under-deducted and over-revoked) for users who ONLY have legacy `mgr_legacy_*` / `bat_legacy_*`
-- ledger rows and at least one `'refunded'` legacy order in that SKU family.

-- 1. Membership (`paid_cnt = 0`, `refunded_cnt >= 1`, still `active`): revoke grant, expire membership, zero included quota.
WITH target AS (
    SELECT g.grant_id, g.user_id
    FROM membership_grants g
    WHERE g.grant_id LIKE 'mgr_legacy_%'
      AND g.status = 'active'
      AND NOT EXISTS (
          SELECT 1 FROM membership_grants g2
          WHERE g2.user_id = g.user_id
            AND g2.grant_id != g.grant_id
      )
      AND (
          SELECT COUNT(*) FROM billing_orders o
          WHERE o.user_id = g.user_id
            AND o.sku LIKE 'membership_annual%'
            AND o.status = 'refunded'
      ) >= 1
      AND (
          SELECT COUNT(*) FROM billing_orders o
          WHERE o.user_id = g.user_id
            AND o.sku LIKE 'membership_annual%'
            AND o.status IN ('paid', 'refund_pending')
      ) = 0
),
revoked_grants AS (
    UPDATE membership_grants g
    SET status = 'revoked',
        included_remaining_bytes = 0,
        revoked_at = NOW()
    FROM target t
    WHERE g.grant_id = t.grant_id
    RETURNING g.user_id
),
expired_memberships AS (
    UPDATE memberships m
    SET status = 'expired',
        expires_at = NOW(),
        updated_at = NOW()
    FROM revoked_grants rg
    WHERE m.user_id = rg.user_id
    RETURNING m.user_id
)
UPDATE relay_quotas q
SET included_remaining_bytes = 0,
    updated_at = NOW()
FROM revoked_grants rg
LEFT JOIN expired_memberships em ON em.user_id = rg.user_id
WHERE q.user_id = rg.user_id;

-- 2. Membership (`paid_cnt >= 1`, `refunded_cnt >= 1`, active user): restore over-revoked or clamp under-deducted legacy grant.
WITH target AS (
    SELECT
        g.grant_id,
        g.user_id,
        g.status AS old_status,
        g.days AS old_days,
        g.included_bytes AS old_included_bytes,
        g.included_remaining_bytes AS old_included_remaining_bytes,
        g.order_id AS old_order_id,
        g.granted_at,
        (
            SELECT COUNT(*)::INTEGER FROM billing_orders o
            WHERE o.user_id = g.user_id
              AND o.sku LIKE 'membership_annual%'
              AND o.status IN ('paid', 'refund_pending')
        ) AS paid_cnt,
        (
            SELECT MAX(o.order_id) FROM billing_orders o
            WHERE o.user_id = g.user_id
              AND o.sku LIKE 'membership_annual%'
              AND o.status IN ('paid', 'refund_pending')
              AND NOT EXISTS (
                  SELECT 1 FROM membership_grants g3
                  WHERE g3.order_id = o.order_id
                    AND g3.grant_id != g.grant_id
              )
        ) AS single_order_id
    FROM membership_grants g
    JOIN users u ON u.id = g.user_id
    WHERE g.grant_id LIKE 'mgr_legacy_%'
      AND u.status != 'deleted'
      AND NOT EXISTS (
          SELECT 1 FROM membership_grants g2
          WHERE g2.user_id = g.user_id
            AND g2.grant_id != g.grant_id
      )
      AND (
          SELECT COUNT(*) FROM billing_orders o
          WHERE o.user_id = g.user_id
            AND o.sku LIKE 'membership_annual%'
            AND o.status = 'refunded'
      ) >= 1
),
needs_fix AS (
    SELECT
        t.*,
        (t.paid_cnt * 365)::INTEGER AS target_days,
        (t.paid_cnt::BIGINT * 1099511627776::BIGINT) AS target_bytes,
        CASE WHEN t.paid_cnt = 1 THEN t.single_order_id ELSE NULL END AS target_order_id
    FROM target t
    WHERE t.paid_cnt >= 1
      AND (
          t.old_status = 'revoked'
          OR t.old_days != t.paid_cnt * 365
          OR t.old_included_bytes != t.paid_cnt::BIGINT * 1099511627776::BIGINT
          OR t.old_included_remaining_bytes > t.paid_cnt::BIGINT * 1099511627776::BIGINT
          OR t.old_order_id IS DISTINCT FROM (CASE WHEN t.paid_cnt = 1 THEN t.single_order_id ELSE NULL END)
      )
),
updated_grants AS (
    UPDATE membership_grants g
    SET status = 'active',
        revoked_at = NULL,
        days = nf.target_days,
        included_bytes = nf.target_bytes,
        included_remaining_bytes = CASE
            WHEN nf.old_status = 'revoked' THEN nf.target_bytes
            ELSE LEAST(GREATEST(nf.old_included_remaining_bytes, 0::BIGINT), nf.target_bytes)
        END,
        order_id = nf.target_order_id
    FROM needs_fix nf
    WHERE g.grant_id = nf.grant_id
    RETURNING g.user_id, g.days, g.included_remaining_bytes, g.granted_at
),
recomputed_memberships AS (
    INSERT INTO memberships (user_id, status, expires_at, updated_at)
    SELECT
        ug.user_id,
        CASE
            WHEN ug.granted_at + make_interval(days => ug.days) > NOW() THEN 'active'
            ELSE 'expired'
        END,
        ug.granted_at + make_interval(days => ug.days),
        NOW()
    FROM updated_grants ug
    ON CONFLICT (user_id) DO UPDATE SET
        status = EXCLUDED.status,
        expires_at = EXCLUDED.expires_at,
        updated_at = NOW()
    RETURNING user_id
)
INSERT INTO relay_quotas (user_id, included_remaining_bytes, topup_remaining_bytes, total_used_bytes, updated_at)
SELECT ug.user_id, ug.included_remaining_bytes, 0, 0, NOW()
FROM updated_grants ug
LEFT JOIN recomputed_memberships rm ON rm.user_id = ug.user_id
ON CONFLICT (user_id) DO UPDATE SET
    included_remaining_bytes = EXCLUDED.included_remaining_bytes,
    updated_at = NOW();

-- 3. Top-up (`paid_cnt = 0`, `refunded_cnt >= 1`, still `active`): revoke batch and zero top-up quota.
WITH target AS (
    SELECT b.batch_id, b.user_id
    FROM quota_topup_batches b
    WHERE b.batch_id LIKE 'bat_legacy_%'
      AND b.status = 'active'
      AND NOT EXISTS (
          SELECT 1 FROM quota_topup_batches b2
          WHERE b2.user_id = b.user_id
            AND b2.batch_id != b.batch_id
      )
      AND (
          SELECT COUNT(*) FROM billing_orders o
          WHERE o.user_id = b.user_id
            AND (o.sku LIKE 'relay_topup_1tb%' OR o.sku LIKE 'relay_quota_1tb%')
            AND o.status = 'refunded'
      ) >= 1
      AND (
          SELECT COUNT(*) FROM billing_orders o
          WHERE o.user_id = b.user_id
            AND (o.sku LIKE 'relay_topup_1tb%' OR o.sku LIKE 'relay_quota_1tb%')
            AND o.status IN ('paid', 'refund_pending')
      ) = 0
),
revoked_batches AS (
    UPDATE quota_topup_batches b
    SET status = 'revoked',
        remaining_bytes = 0,
        revoked_at = NOW()
    FROM target t
    WHERE b.batch_id = t.batch_id
    RETURNING b.user_id
)
UPDATE relay_quotas q
SET topup_remaining_bytes = 0,
    updated_at = NOW()
FROM revoked_batches rb
WHERE q.user_id = rb.user_id;

-- 4. Top-up (`paid_cnt >= 1`, `refunded_cnt >= 1`, active user): restore over-revoked or clamp under-deducted legacy batch.
WITH target AS (
    SELECT
        b.batch_id,
        b.user_id,
        b.status AS old_status,
        b.initial_bytes AS old_initial_bytes,
        b.remaining_bytes AS old_remaining_bytes,
        b.order_id AS old_order_id,
        (
            SELECT COUNT(*)::BIGINT FROM billing_orders o
            WHERE o.user_id = b.user_id
              AND (o.sku LIKE 'relay_topup_1tb%' OR o.sku LIKE 'relay_quota_1tb%')
              AND o.status IN ('paid', 'refund_pending')
        ) AS paid_cnt,
        (
            SELECT MAX(o.order_id) FROM billing_orders o
            WHERE o.user_id = b.user_id
              AND (o.sku LIKE 'relay_topup_1tb%' OR o.sku LIKE 'relay_quota_1tb%')
              AND o.status IN ('paid', 'refund_pending')
              AND NOT EXISTS (
                  SELECT 1 FROM quota_topup_batches b3
                  WHERE b3.order_id = o.order_id
                    AND b3.batch_id != b.batch_id
              )
        ) AS single_order_id
    FROM quota_topup_batches b
    JOIN users u ON u.id = b.user_id
    WHERE b.batch_id LIKE 'bat_legacy_%'
      AND u.status != 'deleted'
      AND NOT EXISTS (
          SELECT 1 FROM quota_topup_batches b2
          WHERE b2.user_id = b.user_id
            AND b2.batch_id != b.batch_id
      )
      AND (
          SELECT COUNT(*) FROM billing_orders o
          WHERE o.user_id = b.user_id
            AND (o.sku LIKE 'relay_topup_1tb%' OR o.sku LIKE 'relay_quota_1tb%')
            AND o.status = 'refunded'
      ) >= 1
),
needs_fix AS (
    SELECT
        t.*,
        (t.paid_cnt * 1099511627776::BIGINT) AS target_bytes,
        CASE WHEN t.paid_cnt = 1 THEN t.single_order_id ELSE NULL END AS target_order_id
    FROM target t
    WHERE t.paid_cnt >= 1
      AND (
          t.old_status = 'revoked'
          OR t.old_initial_bytes != t.paid_cnt * 1099511627776::BIGINT
          OR t.old_remaining_bytes > t.paid_cnt * 1099511627776::BIGINT
          OR t.old_order_id IS DISTINCT FROM (CASE WHEN t.paid_cnt = 1 THEN t.single_order_id ELSE NULL END)
      )
),
updated_batches AS (
    UPDATE quota_topup_batches b
    SET status = 'active',
        revoked_at = NULL,
        initial_bytes = nf.target_bytes,
        remaining_bytes = CASE
            WHEN nf.old_status = 'revoked' THEN nf.target_bytes
            ELSE LEAST(GREATEST(nf.old_remaining_bytes, 0::BIGINT), nf.target_bytes)
        END,
        order_id = nf.target_order_id
    FROM needs_fix nf
    WHERE b.batch_id = nf.batch_id
    RETURNING b.user_id, b.remaining_bytes
)
INSERT INTO relay_quotas (user_id, included_remaining_bytes, topup_remaining_bytes, total_used_bytes, updated_at)
SELECT ub.user_id, 0, ub.remaining_bytes, 0, NOW()
FROM updated_batches ub
ON CONFLICT (user_id) DO UPDATE SET
    topup_remaining_bytes = EXCLUDED.topup_remaining_bytes,
    updated_at = NOW();
