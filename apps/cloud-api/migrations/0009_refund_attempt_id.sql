-- R4-15: Persist per-attempt refund correlation ID (`ratt_<uuid>`) for strict async webhook attribution.
ALTER TABLE billing_orders ADD COLUMN IF NOT EXISTS refund_attempt_id TEXT;
