-- M-01: Provably bounded cross-Relay quota reservations & reservation-attributed settlement.
CREATE TABLE IF NOT EXISTS relay_quota_reservations (
    reservation_id    TEXT PRIMARY KEY,
    user_id           TEXT NOT NULL REFERENCES users(id),
    relay_id          TEXT NOT NULL,
    shared_project_id TEXT NOT NULL,
    reserved_bytes    BIGINT NOT NULL,
    consumed_bytes    BIGINT NOT NULL DEFAULT 0,
    status            TEXT NOT NULL CHECK (status IN ('active', 'settled', 'expired', 'released')),
    expires_at        BIGINT NOT NULL,
    created_at        TIMESTAMPTZ NOT NULL,
    updated_at        TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_relay_res_user_status
    ON relay_quota_reservations (user_id, status, expires_at);
CREATE INDEX IF NOT EXISTS idx_relay_res_user_relay
    ON relay_quota_reservations (user_id, relay_id, status, expires_at);

ALTER TABLE relay_usage_events ADD COLUMN IF NOT EXISTS reservation_id TEXT;
