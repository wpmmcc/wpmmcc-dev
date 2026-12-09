-- Existing invites remain redeemable until explicitly deactivated.
ALTER TABLE template_invite_codes ADD COLUMN IF NOT EXISTS disabled_at TIMESTAMPTZ;
