-- Appendix R-10 / R4-16: Safe, non-destructive reconciliation of historically corrupted multi-order
-- legacy membership grants (`mgr_legacy_*`) and top-up batches (`bat_legacy_*`), including mixed
-- accounts that also hold newer non-legacy grants/batches.
-- Counts ONLY legacy orders (orders NOT linked to any non-legacy grant/batch), never inflates
-- valid active rows (e.g. 35d remaining or expired 10d rows), never revives consumed top-ups,
-- and aggregates across ALL active grants/batches when recomputing `memberships` and `relay_quotas`.

-- 1. Membership (`legacy_paid_cnt = 0`, `legacy_refunded_cnt >= 1`, still `active`):
--    revoke `mgr_legacy_*`, then recompute `memberships` & `relay_quotas` from remaining active grants.
WITH RECURSIVE target AS (
    SELECT g.grant_id, g.user_id
    FROM membership_grants g
    WHERE g.grant_id LIKE 'mgr_legacy_%'
      AND g.status = 'active'
      AND (
          SELECT COUNT(*) FROM billing_orders o
          WHERE o.user_id = g.user_id
            AND o.sku LIKE 'membership_annual%'
            AND o.status = 'refunded'
            AND NOT EXISTS (
                SELECT 1 FROM membership_grants g2
                WHERE g2.order_id = o.order_id
                  AND g2.grant_id NOT LIKE 'mgr_legacy_%'
            )
      ) >= 1
      AND (
          SELECT COUNT(*) FROM billing_orders o
          WHERE o.user_id = g.user_id
            AND o.sku LIKE 'membership_annual%'
            AND o.status IN ('paid', 'refund_pending')
            AND NOT EXISTS (
                SELECT 1 FROM membership_grants g2
                WHERE g2.order_id = o.order_id
                  AND g2.grant_id NOT LIKE 'mgr_legacy_%'
            )
      ) = 0
),
revoked_grants AS (
    UPDATE membership_grants g
    SET status = 'revoked',
        included_remaining_bytes = 0,
        revoked_at = NOW()
    FROM target t
    WHERE g.grant_id = t.grant_id
    RETURNING g.grant_id, g.user_id
),
touched_users AS (
    SELECT DISTINCT user_id FROM revoked_grants
),
post_active_grants AS (
    SELECT g.grant_id, g.user_id, g.granted_at, g.days, g.included_remaining_bytes
    FROM membership_grants g
    JOIN touched_users tu ON tu.user_id = g.user_id
    WHERE g.status = 'active'
      AND NOT EXISTS (
          SELECT 1 FROM revoked_grants rg WHERE rg.grant_id = g.grant_id
      )
),
ordered_grants AS (
    SELECT
        pag.user_id,
        pag.granted_at,
        pag.days,
        ROW_NUMBER() OVER (PARTITION BY pag.user_id ORDER BY pag.granted_at ASC, pag.grant_id ASC) AS rn
    FROM post_active_grants pag
),
chained_expiry AS (
    SELECT
        og.user_id,
        og.rn,
        og.granted_at + make_interval(days => og.days) AS expires_at
    FROM ordered_grants og
    WHERE og.rn = 1
    UNION ALL
    SELECT
        og.user_id,
        og.rn,
        GREATEST(ce.expires_at, og.granted_at) + make_interval(days => og.days) AS expires_at
    FROM chained_expiry ce
    JOIN ordered_grants og
      ON og.user_id = ce.user_id
     AND og.rn = ce.rn + 1
),
agg_grants AS (
    SELECT
        tu.user_id,
        (SELECT MAX(ce.expires_at) FROM chained_expiry ce WHERE ce.user_id = tu.user_id) AS expires_at,
        COALESCE((
            SELECT SUM(GREATEST(pag.included_remaining_bytes, 0::BIGINT))::BIGINT
            FROM post_active_grants pag
            WHERE pag.user_id = tu.user_id
        ), 0::BIGINT) AS total_inc_rem
    FROM touched_users tu
),
recomputed_memberships AS (
    INSERT INTO memberships (user_id, status, expires_at, updated_at)
    SELECT
        ag.user_id,
        CASE
            WHEN ag.expires_at IS NOT NULL AND ag.expires_at > NOW() THEN 'active'
            ELSE 'expired'
        END,
        COALESCE(ag.expires_at, NOW()),
        NOW()
    FROM agg_grants ag
    ON CONFLICT (user_id) DO UPDATE SET
        status = EXCLUDED.status,
        expires_at = EXCLUDED.expires_at,
        updated_at = NOW()
    RETURNING user_id
)
INSERT INTO relay_quotas (user_id, included_remaining_bytes, topup_remaining_bytes, total_used_bytes, updated_at)
SELECT ag.user_id, ag.total_inc_rem, 0, 0, NOW()
FROM agg_grants ag
LEFT JOIN recomputed_memberships rm ON rm.user_id = ag.user_id
ON CONFLICT (user_id) DO UPDATE SET
    included_remaining_bytes = EXCLUDED.included_remaining_bytes,
    updated_at = NOW();

-- 2. Membership (`legacy_paid_cnt >= 1`, `legacy_refunded_cnt >= 1`, active user):
--    - Clamp under-deducted ONLY (`g.status = 'active' AND g.days > legacy_paid_cnt * 365`).
--    - NEVER touch `g` when `g.status = 'active' AND g.days <= legacy_paid_cnt * 365`.
--    - Restore over-revoked ONLY (`g.status = 'revoked' AND g.days >= legacy_paid_cnt * 365 AND granted_at + target_days > NOW()`).
--    - Recompute `memberships` & `relay_quotas` across ALL active grants (legacy + non-legacy).
WITH RECURSIVE target AS (
    SELECT
        g.grant_id,
        g.user_id,
        g.status AS old_status,
        g.days AS old_days,
        g.included_bytes AS old_included_bytes,
        g.included_remaining_bytes AS old_included_remaining_bytes,
        g.granted_at,
        COALESCE(q.total_used_bytes, 0::BIGINT) AS user_total_used_bytes,
        (
            SELECT COUNT(*)::INTEGER FROM billing_orders o
            WHERE o.user_id = g.user_id
              AND o.sku LIKE 'membership_annual%'
              AND o.status IN ('paid', 'refund_pending')
              AND NOT EXISTS (
                  SELECT 1 FROM membership_grants g2
                  WHERE g2.order_id = o.order_id
                    AND g2.grant_id NOT LIKE 'mgr_legacy_%'
              )
        ) AS legacy_paid_cnt,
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
    LEFT JOIN relay_quotas q ON q.user_id = g.user_id
    WHERE g.grant_id LIKE 'mgr_legacy_%'
      AND u.status != 'deleted'
      AND (
          SELECT COUNT(*) FROM billing_orders o
          WHERE o.user_id = g.user_id
            AND o.sku LIKE 'membership_annual%'
            AND o.status = 'refunded'
            AND NOT EXISTS (
                SELECT 1 FROM membership_grants g2
                WHERE g2.order_id = o.order_id
                  AND g2.grant_id NOT LIKE 'mgr_legacy_%'
            )
      ) >= 1
),
needs_fix AS (
    SELECT
        t.*,
        (t.legacy_paid_cnt * 365)::INTEGER AS target_days,
        (t.legacy_paid_cnt::BIGINT * 1099511627776::BIGINT) AS target_bytes,
        CASE WHEN t.legacy_paid_cnt = 1 THEN t.single_order_id ELSE NULL END AS target_order_id
    FROM target t
    WHERE t.legacy_paid_cnt >= 1
      AND (
          (t.old_status = 'active' AND t.old_days > t.legacy_paid_cnt * 365)
          OR (
              t.old_status = 'revoked'
              AND t.old_days >= t.legacy_paid_cnt * 365
              AND t.granted_at + make_interval(days => (t.legacy_paid_cnt * 365)::INTEGER) > NOW()
          )
      )
),
updated_grants AS (
    UPDATE membership_grants g
    SET status = 'active',
        revoked_at = NULL,
        days = nf.target_days,
        included_bytes = CASE
            WHEN nf.old_status = 'revoked' THEN nf.target_bytes
            ELSE LEAST(GREATEST(nf.old_included_bytes, 0::BIGINT), nf.target_bytes)
        END,
        included_remaining_bytes = CASE
            WHEN nf.old_status = 'revoked' THEN
                LEAST(nf.target_bytes, GREATEST(0::BIGINT, nf.target_bytes - GREATEST(nf.user_total_used_bytes, 0::BIGINT)))
            ELSE
                LEAST(GREATEST(nf.old_included_remaining_bytes, 0::BIGINT), nf.target_bytes)
        END,
        order_id = nf.target_order_id
    FROM needs_fix nf
    WHERE g.grant_id = nf.grant_id
    RETURNING g.grant_id, g.user_id, g.granted_at, g.days, g.included_remaining_bytes
),
touched_users AS (
    SELECT DISTINCT user_id FROM updated_grants
),
post_active_grants AS (
    SELECT ug.grant_id, ug.user_id, ug.granted_at, ug.days, ug.included_remaining_bytes
    FROM updated_grants ug
    UNION ALL
    SELECT g.grant_id, g.user_id, g.granted_at, g.days, g.included_remaining_bytes
    FROM membership_grants g
    JOIN touched_users tu ON tu.user_id = g.user_id
    WHERE g.status = 'active'
      AND NOT EXISTS (
          SELECT 1 FROM updated_grants ug WHERE ug.grant_id = g.grant_id
      )
),
ordered_grants AS (
    SELECT
        pag.user_id,
        pag.granted_at,
        pag.days,
        ROW_NUMBER() OVER (PARTITION BY pag.user_id ORDER BY pag.granted_at ASC, pag.grant_id ASC) AS rn
    FROM post_active_grants pag
),
chained_expiry AS (
    SELECT
        og.user_id,
        og.rn,
        og.granted_at + make_interval(days => og.days) AS expires_at
    FROM ordered_grants og
    WHERE og.rn = 1
    UNION ALL
    SELECT
        og.user_id,
        og.rn,
        GREATEST(ce.expires_at, og.granted_at) + make_interval(days => og.days) AS expires_at
    FROM chained_expiry ce
    JOIN ordered_grants og
      ON og.user_id = ce.user_id
     AND og.rn = ce.rn + 1
),
agg_grants AS (
    SELECT
        tu.user_id,
        (SELECT MAX(ce.expires_at) FROM chained_expiry ce WHERE ce.user_id = tu.user_id) AS expires_at,
        COALESCE((
            SELECT SUM(GREATEST(pag.included_remaining_bytes, 0::BIGINT))::BIGINT
            FROM post_active_grants pag
            WHERE pag.user_id = tu.user_id
        ), 0::BIGINT) AS total_inc_rem
    FROM touched_users tu
),
recomputed_memberships AS (
    INSERT INTO memberships (user_id, status, expires_at, updated_at)
    SELECT
        ag.user_id,
        CASE
            WHEN ag.expires_at IS NOT NULL AND ag.expires_at > NOW() THEN 'active'
            ELSE 'expired'
        END,
        COALESCE(ag.expires_at, NOW()),
        NOW()
    FROM agg_grants ag
    ON CONFLICT (user_id) DO UPDATE SET
        status = EXCLUDED.status,
        expires_at = EXCLUDED.expires_at,
        updated_at = NOW()
    RETURNING user_id
)
INSERT INTO relay_quotas (user_id, included_remaining_bytes, topup_remaining_bytes, total_used_bytes, updated_at)
SELECT ag.user_id, ag.total_inc_rem, 0, 0, NOW()
FROM agg_grants ag
LEFT JOIN recomputed_memberships rm ON rm.user_id = ag.user_id
ON CONFLICT (user_id) DO UPDATE SET
    included_remaining_bytes = EXCLUDED.included_remaining_bytes,
    updated_at = NOW();

-- 3. Top-up (`legacy_paid_cnt = 0` OR `max_entitled <= 0`, `legacy_refunded_cnt >= 1`):
--    keep/set `status = 'revoked'`, `remaining_bytes = 0` (NEVER revive consumed top-up bytes),
--    and recompute `relay_quotas.topup_remaining_bytes` across ALL remaining active batches.
WITH target AS (
    SELECT
        b.batch_id,
        b.user_id,
        b.status AS old_status,
        b.remaining_bytes AS old_remaining_bytes,
        GREATEST(
            0::BIGINT,
            (
                SELECT COUNT(*)::BIGINT FROM billing_orders o
                WHERE o.user_id = b.user_id
                  AND (o.sku LIKE 'relay_topup_1tb%' OR o.sku LIKE 'relay_quota_1tb%')
                  AND o.status IN ('paid', 'refund_pending')
                  AND NOT EXISTS (
                      SELECT 1 FROM quota_topup_batches b2
                      WHERE b2.order_id = o.order_id
                        AND b2.batch_id NOT LIKE 'bat_legacy_%'
                  )
            ) * 1099511627776::BIGINT
            - GREATEST(COALESCE(b.consumed_bytes, 0::BIGINT), 0::BIGINT)
        ) AS max_entitled,
        (
            SELECT COUNT(*)::BIGINT FROM billing_orders o
            WHERE o.user_id = b.user_id
              AND (o.sku LIKE 'relay_topup_1tb%' OR o.sku LIKE 'relay_quota_1tb%')
              AND o.status IN ('paid', 'refund_pending')
              AND NOT EXISTS (
                  SELECT 1 FROM quota_topup_batches b2
                  WHERE b2.order_id = o.order_id
                    AND b2.batch_id NOT LIKE 'bat_legacy_%'
              )
        ) AS legacy_paid_cnt
    FROM quota_topup_batches b
    WHERE b.batch_id LIKE 'bat_legacy_%'
      AND (
          SELECT COUNT(*) FROM billing_orders o
          WHERE o.user_id = b.user_id
            AND (o.sku LIKE 'relay_topup_1tb%' OR o.sku LIKE 'relay_quota_1tb%')
            AND o.status = 'refunded'
            AND NOT EXISTS (
                SELECT 1 FROM quota_topup_batches b2
                WHERE b2.order_id = o.order_id
                  AND b2.batch_id NOT LIKE 'bat_legacy_%'
            )
      ) >= 1
),
revoked_batches AS (
    UPDATE quota_topup_batches b
    SET status = 'revoked',
        remaining_bytes = 0,
        revoked_at = COALESCE(b.revoked_at, NOW())
    FROM target t
    WHERE b.batch_id = t.batch_id
      AND (t.legacy_paid_cnt = 0 OR t.max_entitled <= 0)
      AND (t.old_status = 'active' OR t.old_remaining_bytes > 0)
    RETURNING b.batch_id, b.user_id
),
touched_users AS (
    SELECT DISTINCT user_id FROM revoked_batches
),
agg_batches AS (
    SELECT
        tu.user_id,
        COALESCE((
            SELECT SUM(GREATEST(b.remaining_bytes, 0::BIGINT))::BIGINT
            FROM quota_topup_batches b
            WHERE b.user_id = tu.user_id
              AND b.status = 'active'
              AND NOT EXISTS (
                  SELECT 1 FROM revoked_batches rb WHERE rb.batch_id = b.batch_id
              )
        ), 0::BIGINT) AS total_topup_rem
    FROM touched_users tu
)
INSERT INTO relay_quotas (user_id, included_remaining_bytes, topup_remaining_bytes, total_used_bytes, updated_at)
SELECT ab.user_id, 0, ab.total_topup_rem, 0, NOW()
FROM agg_batches ab
ON CONFLICT (user_id) DO UPDATE SET
    topup_remaining_bytes = EXCLUDED.topup_remaining_bytes,
    updated_at = NOW();

-- 4. Top-up (`legacy_paid_cnt >= 1`, `legacy_refunded_cnt >= 1`, `max_entitled > 0`, active user):
--    - Clamp downward ONLY when `b.status = 'active'` and (`b.initial_bytes > target_bytes` or `b.remaining_bytes > max_entitled`).
--    - Restore over-revoked ONLY when `b.status = 'revoked'` and `b.initial_bytes >= target_bytes` and `max_entitled > 0`.
--    - Recompute `relay_quotas.topup_remaining_bytes` across ALL active batches (legacy + non-legacy).
WITH target AS (
    SELECT
        b.batch_id,
        b.user_id,
        b.status AS old_status,
        b.initial_bytes AS old_initial_bytes,
        b.remaining_bytes AS old_remaining_bytes,
        GREATEST(COALESCE(b.consumed_bytes, 0::BIGINT), 0::BIGINT) AS consumed_bytes,
        (
            SELECT COUNT(*)::BIGINT FROM billing_orders o
            WHERE o.user_id = b.user_id
              AND (o.sku LIKE 'relay_topup_1tb%' OR o.sku LIKE 'relay_quota_1tb%')
              AND o.status IN ('paid', 'refund_pending')
              AND NOT EXISTS (
                  SELECT 1 FROM quota_topup_batches b2
                  WHERE b2.order_id = o.order_id
                    AND b2.batch_id NOT LIKE 'bat_legacy_%'
              )
        ) AS legacy_paid_cnt,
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
      AND (
          SELECT COUNT(*) FROM billing_orders o
          WHERE o.user_id = b.user_id
            AND (o.sku LIKE 'relay_topup_1tb%' OR o.sku LIKE 'relay_quota_1tb%')
            AND o.status = 'refunded'
            AND NOT EXISTS (
                SELECT 1 FROM quota_topup_batches b2
                WHERE b2.order_id = o.order_id
                  AND b2.batch_id NOT LIKE 'bat_legacy_%'
            )
      ) >= 1
),
sized AS (
    SELECT
        t.*,
        (t.legacy_paid_cnt * 1099511627776::BIGINT) AS target_bytes,
        GREATEST(0::BIGINT, (t.legacy_paid_cnt * 1099511627776::BIGINT) - t.consumed_bytes) AS max_entitled,
        CASE WHEN t.legacy_paid_cnt = 1 THEN t.single_order_id ELSE NULL END AS target_order_id
    FROM target t
    WHERE t.legacy_paid_cnt >= 1
),
needs_fix AS (
    SELECT s.*
    FROM sized s
    WHERE s.max_entitled > 0
      AND (
          (s.old_status = 'active' AND (s.old_initial_bytes > s.target_bytes OR s.old_remaining_bytes > s.max_entitled))
          OR (s.old_status = 'revoked' AND s.old_initial_bytes >= s.target_bytes)
      )
),
updated_batches AS (
    UPDATE quota_topup_batches b
    SET status = 'active',
        revoked_at = NULL,
        initial_bytes = CASE
            WHEN nf.old_status = 'revoked' THEN nf.target_bytes
            ELSE LEAST(GREATEST(nf.old_initial_bytes, 0::BIGINT), nf.target_bytes)
        END,
        remaining_bytes = CASE
            WHEN nf.old_status = 'revoked' THEN nf.max_entitled
            ELSE LEAST(GREATEST(nf.old_remaining_bytes, 0::BIGINT), nf.max_entitled)
        END,
        order_id = nf.target_order_id
    FROM needs_fix nf
    WHERE b.batch_id = nf.batch_id
    RETURNING b.batch_id, b.user_id, b.remaining_bytes
),
touched_users AS (
    SELECT DISTINCT user_id FROM updated_batches
),
agg_batches AS (
    SELECT
        tu.user_id,
        COALESCE((
            SELECT SUM(GREATEST(ub.remaining_bytes, 0::BIGINT))::BIGINT
            FROM updated_batches ub
            WHERE ub.user_id = tu.user_id
        ), 0::BIGINT)
        + COALESCE((
            SELECT SUM(GREATEST(b.remaining_bytes, 0::BIGINT))::BIGINT
            FROM quota_topup_batches b
            WHERE b.user_id = tu.user_id
              AND b.status = 'active'
              AND NOT EXISTS (
                  SELECT 1 FROM updated_batches ub WHERE ub.batch_id = b.batch_id
              )
        ), 0::BIGINT) AS total_topup_rem
    FROM touched_users tu
)
INSERT INTO relay_quotas (user_id, included_remaining_bytes, topup_remaining_bytes, total_used_bytes, updated_at)
SELECT ab.user_id, 0, ab.total_topup_rem, 0, NOW()
FROM agg_batches ab
ON CONFLICT (user_id) DO UPDATE SET
    topup_remaining_bytes = EXCLUDED.topup_remaining_bytes,
    updated_at = NOW();
