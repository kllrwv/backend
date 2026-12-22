ALTER TABLE accounts ADD COLUMN name_style jsonb NOT NULL DEFAULT '{}'::jsonb;
