ALTER TABLE accounts DROP CONSTRAINT accounts_required_links,
    ADD CONSTRAINT accounts_required_telegram CHECK (review_account OR telegram_id IS NOT NULL);
