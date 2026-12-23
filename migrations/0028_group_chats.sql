ALTER TABLE accounts ADD COLUMN group_access text NOT NULL DEFAULT 'following' CHECK(group_access IN ('everyone','following','nobody'));
CREATE TABLE chat_groups (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name text NOT NULL CHECK(length(name) BETWEEN 1 AND 64),
    description text NOT NULL DEFAULT '' CHECK(length(description)<=240),
    public boolean NOT NULL DEFAULT false,
    invite uuid NOT NULL DEFAULT gen_random_uuid(),
    created timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX chat_groups_public ON chat_groups(lower(name)) WHERE public;
CREATE TABLE group_members (
    room uuid NOT NULL REFERENCES chat_groups ON DELETE CASCADE,
    account uuid NOT NULL REFERENCES accounts ON DELETE CASCADE,
    role text NOT NULL CHECK(role IN ('owner','admin','member','left','banned')),
    muted boolean NOT NULL DEFAULT false,
    through_id bigint NOT NULL DEFAULT 0,
    joined timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY(room,account)
);
CREATE UNIQUE INDEX group_owner ON group_members(room) WHERE role='owner';
CREATE INDEX groups_by_account ON group_members(account,room);
CREATE VIEW active_members AS SELECT m.* FROM group_members m JOIN accounts a ON a.id=m.account WHERE m.role IN ('owner','admin','member') AND a.deleted_at IS NULL;
CREATE FUNCTION replace_group_owner() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF EXISTS(SELECT FROM chat_groups WHERE id=OLD.room) THEN
        UPDATE group_members SET role='owner' WHERE room=OLD.room AND account=(
            SELECT account FROM active_members WHERE room=OLD.room ORDER BY role='admin' DESC,joined,account LIMIT 1
        );
        IF NOT FOUND THEN DELETE FROM chat_groups WHERE id=OLD.room; END IF;
    END IF;
    RETURN OLD;
END
$$;
CREATE TRIGGER replace_group_owner AFTER DELETE ON group_members FOR EACH ROW WHEN(OLD.role='owner') EXECUTE FUNCTION replace_group_owner();
CREATE TABLE group_messages (
    id bigint PRIMARY KEY DEFAULT nextval('direct_messages_id_seq'),
    room uuid NOT NULL REFERENCES chat_groups ON DELETE CASCADE,
    sender uuid NOT NULL REFERENCES accounts ON DELETE CASCADE,
    request uuid NOT NULL,
    payload bytea NOT NULL,
    attachment bytea,
    attachment_object_id uuid UNIQUE,
    sent timestamptz NOT NULL DEFAULT clock_timestamp(),
    UNIQUE(room,sender,request),
    CHECK(attachment IS NULL OR attachment_object_id IS NULL)
);
CREATE INDEX group_history ON group_messages(room,id DESC);
CREATE INDEX group_sender ON group_messages(sender);
CREATE TRIGGER queue_group_attachment AFTER DELETE ON group_messages FOR EACH ROW EXECUTE FUNCTION queue_chat_attachment_delete();
CREATE TABLE group_hidden (
    account uuid REFERENCES accounts ON DELETE CASCADE,
    message bigint REFERENCES group_messages ON DELETE CASCADE,
    PRIMARY KEY(message,account)
);
CREATE VIEW group_visible AS
SELECT g.*,m.account AS viewer,m.through_id,m.muted,a.display_name AS author,a.username
FROM group_messages g JOIN active_members m ON m.room=g.room
JOIN accounts a ON a.id=g.sender AND a.deleted_at IS NULL
WHERE NOT accounts_blocked(g.sender,m.account)
AND NOT EXISTS(SELECT FROM group_hidden WHERE account=m.account AND message=g.id);
ALTER TABLE web_push_jobs ADD COLUMN group_message_id bigint REFERENCES group_messages ON DELETE CASCADE;
CREATE INDEX push_group_message ON web_push_jobs(group_message_id) WHERE group_message_id IS NOT NULL;
CREATE FUNCTION enqueue_group_push() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO web_push_jobs(session_id,kind,group_message_id,available_at)
    SELECT s.session_id,'message',NEW.id,now()+interval '2 seconds'
    FROM active_members m JOIN web_push_subscriptions s ON s.account_id=m.account
    WHERE m.room=NEW.room AND NOT m.muted AND m.account<>NEW.sender AND NOT accounts_blocked(NEW.sender,m.account);
    RETURN NEW;
END
$$;
CREATE TRIGGER enqueue_group_push AFTER INSERT ON group_messages FOR EACH ROW EXECUTE FUNCTION enqueue_group_push();
