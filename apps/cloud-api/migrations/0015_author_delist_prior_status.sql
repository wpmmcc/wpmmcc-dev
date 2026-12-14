-- H05 / PUB-03 §4.3: remember pre-delist status so author relist cannot skip review.
ALTER TABLE templates
    ADD COLUMN IF NOT EXISTS author_delist_prior_status TEXT;

ALTER TABLE templates
    ADD COLUMN IF NOT EXISTS author_delist_prior_review_status TEXT;
