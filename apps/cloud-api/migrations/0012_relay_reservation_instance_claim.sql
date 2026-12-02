-- R-11: Bind each relay_quota_reservations row atomically to a single claiming relay instance_id.
ALTER TABLE relay_quota_reservations ADD COLUMN IF NOT EXISTS claimed_instance_id TEXT;
ALTER TABLE relay_quota_reservations ADD COLUMN IF NOT EXISTS claimed_at TIMESTAMPTZ;
