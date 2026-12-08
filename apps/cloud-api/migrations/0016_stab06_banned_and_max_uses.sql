-- STAB-06: align templates.status enum (include banned) and invite max_uses range with app/SQLite.

ALTER TABLE templates DROP CONSTRAINT IF EXISTS templates_status_check;
ALTER TABLE templates
    ADD CONSTRAINT templates_status_check
    CHECK (status IN ('active', 'pending_review', 'suspended', 'banned', 'deleted'));

ALTER TABLE template_invite_codes DROP CONSTRAINT IF EXISTS template_invite_codes_max_uses_check;
ALTER TABLE template_invite_codes
    ADD CONSTRAINT template_invite_codes_max_uses_check
    CHECK (max_uses >= 1 AND max_uses <= 10000);
