ALTER TABLE accounts ADD COLUMN purge_after timestamptz, ADD COLUMN avatar_hidden_at timestamptz, ADD COLUMN banner_hidden_at timestamptz;
ALTER TABLE posts ADD COLUMN purge_after timestamptz;
CREATE TEMP TABLE historical_moderation ON COMMIT DROP AS
SELECT target_id, details->>'kind' AS kind, created_at FROM admin_events
WHERE action='remove' AND undone_by IS NULL
UNION ALL
SELECT r.target_id, r.target_kind, e.created_at FROM admin_events e JOIN reports r ON r.id=e.target_id
WHERE e.action='report_review' AND e.details->>'remove'='true' AND e.undone_by IS NULL
UNION ALL
SELECT target_id, action, created_at FROM admin_events
WHERE action IN ('avatar','banner') AND undone_by IS NULL;
UPDATE accounts a SET purge_after=CASE WHEN EXISTS (
    SELECT 1 FROM historical_moderation m WHERE m.target_id=a.id AND m.kind='account' AND m.created_at=a.deleted_at
) THEN a.deleted_at+interval '30 days' ELSE now() END WHERE a.deleted_at IS NOT NULL;
UPDATE posts p SET purge_after=CASE WHEN EXISTS (
    SELECT 1 FROM historical_moderation m WHERE m.target_id=p.id AND m.kind IN ('post','comment') AND m.created_at=p.deleted_at
) THEN p.deleted_at+interval '30 days' ELSE now() END WHERE p.deleted_at IS NOT NULL;
UPDATE accounts a SET
    avatar_hidden_at=CASE WHEN avatar_hidden THEN coalesce((SELECT max(created_at) FROM historical_moderation m WHERE m.target_id=a.id AND m.kind='avatar'),now()) END,
    banner_hidden_at=CASE WHEN banner_hidden THEN coalesce((SELECT max(created_at) FROM historical_moderation m WHERE m.target_id=a.id AND m.kind='banner'),now()) END
WHERE avatar_hidden OR banner_hidden;
CREATE INDEX accounts_purge_due ON accounts(purge_after) WHERE purge_after IS NOT NULL;
CREATE INDEX posts_purge_due ON posts(purge_after) WHERE purge_after IS NOT NULL;
CREATE INDEX post_media_purge_due ON post_media(deleted_at) WHERE deleted_at IS NOT NULL;
CREATE INDEX polls_purge_due ON polls(deleted_at) WHERE deleted_at IS NOT NULL;
CREATE FUNCTION schedule_content_purge() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP='INSERT' OR NEW.deleted_at IS DISTINCT FROM OLD.deleted_at THEN
        NEW.purge_after=NEW.deleted_at+interval '30 days';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER account_purge_schedule BEFORE INSERT OR UPDATE OF deleted_at ON accounts FOR EACH ROW EXECUTE FUNCTION schedule_content_purge();
CREATE TRIGGER post_purge_schedule BEFORE INSERT OR UPDATE OF deleted_at ON posts FOR EACH ROW EXECUTE FUNCTION schedule_content_purge();
CREATE FUNCTION schedule_hidden_media_purge() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP='INSERT' OR NEW.avatar_hidden IS DISTINCT FROM OLD.avatar_hidden THEN
        NEW.avatar_hidden_at=CASE WHEN NEW.avatar_hidden THEN now() END;
    END IF;
    IF TG_OP='INSERT' OR NEW.banner_hidden IS DISTINCT FROM OLD.banner_hidden THEN
        NEW.banner_hidden_at=CASE WHEN NEW.banner_hidden THEN now() END;
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER hidden_media_purge_schedule BEFORE INSERT OR UPDATE OF avatar_hidden,banner_hidden ON accounts FOR EACH ROW EXECUTE FUNCTION schedule_hidden_media_purge();
ALTER TABLE media_gc ADD COLUMN owner_id uuid;
CREATE INDEX media_gc_owner ON media_gc(owner_id) WHERE owner_id IS NOT NULL;
CREATE OR REPLACE FUNCTION queue_avatar_delete() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.avatar_object_id IS NOT NULL THEN
        INSERT INTO media_gc(object_id,delete_after,owner_id) VALUES (OLD.avatar_object_id, now(), OLD.id) ON CONFLICT DO NOTHING;
    END IF;
    IF TG_OP='DELETE' THEN
        UPDATE media_gc SET delete_after=least(delete_after,now()) WHERE owner_id=OLD.id;
        UPDATE admin_events SET undo=NULL WHERE target_id=OLD.id AND undo IS NOT NULL;
    END IF;
    RETURN OLD;
END
$$;
CREATE OR REPLACE FUNCTION queue_banner_delete() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.banner_object_id IS NOT NULL THEN
        INSERT INTO media_gc(object_id,delete_after,owner_id) VALUES (OLD.banner_object_id,now(),OLD.id) ON CONFLICT DO NOTHING;
    END IF;
    RETURN OLD;
END
$$;
