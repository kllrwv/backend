ALTER TABLE chat_groups ADD COLUMN slug text UNIQUE;
UPDATE chat_groups SET slug=replace(id::text,'-','') WHERE public;
ALTER TABLE chat_groups ADD CONSTRAINT group_address CHECK (
    (NOT public AND slug IS NULL) OR
    (public AND slug IS NOT NULL AND slug ~ '^[a-z0-9][a-z0-9_-]{2,31}$')
);
DROP INDEX chat_groups_public;
CREATE TABLE group_avatars (
    room uuid PRIMARY KEY REFERENCES chat_groups ON DELETE CASCADE,
    version uuid NOT NULL DEFAULT gen_random_uuid(),
    attachment_object_id uuid UNIQUE,
    image bytea,
    CHECK ((image IS NULL) <> (attachment_object_id IS NULL))
);
CREATE TRIGGER queue_group_avatar AFTER DELETE ON group_avatars FOR EACH ROW EXECUTE FUNCTION queue_chat_attachment_delete();
