ALTER TABLE direct_messages ADD COLUMN attachment_object_id uuid UNIQUE,
    ADD CONSTRAINT chat_attachment_single_storage CHECK (attachment IS NULL OR attachment_object_id IS NULL);
CREATE FUNCTION queue_chat_attachment_delete() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.attachment_object_id IS NOT NULL THEN
        INSERT INTO media_gc VALUES (OLD.attachment_object_id, now()) ON CONFLICT DO NOTHING;
    END IF;
    RETURN OLD;
END
$$;
CREATE TRIGGER queue_chat_attachment AFTER DELETE ON direct_messages FOR EACH ROW EXECUTE FUNCTION queue_chat_attachment_delete();
