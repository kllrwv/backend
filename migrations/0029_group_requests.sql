ALTER TABLE chat_groups ADD COLUMN approval boolean NOT NULL DEFAULT false;
ALTER TABLE group_members DROP CONSTRAINT group_members_role_check,
    ADD CONSTRAINT group_members_role_check CHECK(role IN ('owner','admin','member','left','banned','pending'));
