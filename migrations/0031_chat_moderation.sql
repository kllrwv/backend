ALTER TABLE chat_groups ADD COLUMN verified boolean NOT NULL DEFAULT false,
    ADD COLUMN aliases text[] NOT NULL DEFAULT '{}' CHECK(cardinality(aliases)<=72),
    ADD COLUMN deleted_at timestamptz;
CREATE TABLE group_addresses (
    address text PRIMARY KEY CHECK(address ~ '^[a-z0-9][a-z0-9_-]{2,31}$'),
    room uuid NOT NULL REFERENCES chat_groups ON DELETE CASCADE
);
CREATE INDEX group_addresses_room ON group_addresses(room);
INSERT INTO group_addresses(address,room) SELECT slug,id FROM chat_groups WHERE public;
CREATE FUNCTION sync_group_addresses() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    DELETE FROM group_addresses WHERE room=NEW.id;
    INSERT INTO group_addresses(address,room) SELECT address,NEW.id FROM unnest(array_append(NEW.aliases,NEW.slug)) address WHERE address IS NOT NULL;
    RETURN NEW;
END
$$;
CREATE TRIGGER group_links AFTER INSERT OR UPDATE OF slug,aliases ON chat_groups FOR EACH ROW EXECUTE FUNCTION sync_group_addresses();
ALTER TABLE reports DROP CONSTRAINT reports_target_kind_check;
ALTER TABLE reports ADD CHECK(target_kind IN ('account','post','comment','attachment','avatar','banner','poll','group','group_message','direct_chat','direct_message'));
ALTER TABLE direct_messages ADD COLUMN moderation_id uuid NOT NULL UNIQUE DEFAULT gen_random_uuid(), ADD COLUMN deleted_at timestamptz;
ALTER TABLE group_messages ADD COLUMN moderation_id uuid NOT NULL UNIQUE DEFAULT gen_random_uuid(), ADD COLUMN deleted_at timestamptz;
CREATE VIEW live_direct_messages AS SELECT * FROM direct_messages WHERE deleted_at IS NULL;
CREATE VIEW live_groups AS SELECT * FROM chat_groups WHERE deleted_at IS NULL;
CREATE OR REPLACE VIEW group_visible AS
SELECT g.id,g.room,g.sender,g.request,g.payload,g.attachment,g.attachment_object_id,g.sent,m.account AS viewer,m.through_id,m.muted,a.display_name AS author,a.username,g.moderation_id
FROM group_messages g JOIN active_members m ON m.room=g.room
JOIN live_groups c ON c.id=g.room
JOIN accounts a ON a.id=g.sender AND a.deleted_at IS NULL
WHERE g.deleted_at IS NULL AND NOT accounts_blocked(g.sender,m.account)
AND NOT EXISTS(SELECT FROM group_hidden WHERE account=m.account AND message=g.id);
CREATE INDEX group_purge ON chat_groups(deleted_at) WHERE deleted_at IS NOT NULL;
CREATE INDEX group_message_purge ON group_messages(deleted_at) WHERE deleted_at IS NOT NULL;
CREATE INDEX direct_message_purge ON direct_messages(deleted_at) WHERE deleted_at IS NOT NULL;
CREATE VIEW reported_messages AS
SELECT 'group_message'::text AS kind,moderation_id,id,sender,room AS recipient,request,extract(epoch FROM sent)::bigint AS sent,false AS seen,payload,attachment,attachment_object_id,deleted_at FROM group_messages
UNION ALL
SELECT 'direct_message',moderation_id,id,sender,recipient,request,extract(epoch FROM sent)::bigint,seen,payload,attachment,attachment_object_id,deleted_at FROM direct_messages;
