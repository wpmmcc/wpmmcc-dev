-- PERF-02: keyset pagination index for template catalog listing.
-- Trigram (pg_trgm) indexes for ILIKE '%q%' are recommended in production but omitted here
-- so migrations stay role-safe without CREATE EXTENSION privileges.
CREATE INDEX IF NOT EXISTS idx_templates_list_keyset
    ON templates (status, visibility, is_official, created_at DESC, id DESC);
