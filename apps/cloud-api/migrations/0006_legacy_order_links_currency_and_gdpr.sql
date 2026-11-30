-- R-10 / R-13 / P0 #12: Legacy Alipay/WeChat currency repair, legacy grant/batch order_id linking & GDPR deleted status support

UPDATE billing_orders
SET currency = 'CNY'
WHERE provider IN ('alipay', 'wechat_pay', 'wechat')
  AND currency = 'USD';

UPDATE membership_grants
SET order_id = (
    SELECT o.order_id
    FROM billing_orders o
    WHERE o.user_id = membership_grants.user_id
      AND o.sku = 'membership_annual_15usd'
      AND o.status IN ('paid', 'refund_pending')
      AND NOT EXISTS (
          SELECT 1 FROM membership_grants g2 WHERE g2.order_id = o.order_id
      )
    ORDER BY COALESCE(o.paid_at, o.created_at) DESC, o.order_id DESC
    LIMIT 1
)
WHERE grant_id LIKE 'mgr_legacy_%'
  AND order_id IS NULL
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
  ) = 1;

UPDATE quota_topup_batches
SET order_id = (
    SELECT o.order_id
    FROM billing_orders o
    WHERE o.user_id = quota_topup_batches.user_id
      AND o.sku = 'relay_topup_1tb_3usd'
      AND o.status IN ('paid', 'refund_pending')
      AND NOT EXISTS (
          SELECT 1 FROM quota_topup_batches b2 WHERE b2.order_id = o.order_id
      )
    ORDER BY COALESCE(o.paid_at, o.created_at) DESC, o.order_id DESC
    LIMIT 1
)
WHERE batch_id LIKE 'bat_legacy_%'
  AND order_id IS NULL
  AND initial_bytes <= 1099511627776
  AND (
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
  ) = 1;
