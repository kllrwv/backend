ALTER TABLE direct_messages ADD COLUMN sender_hidden boolean NOT NULL DEFAULT false, ADD COLUMN recipient_hidden boolean NOT NULL DEFAULT false;
CREATE INDEX direct_recent ON direct_messages(recipient,id DESC) WHERE NOT recipient_hidden;
ALTER TABLE web_push_jobs DROP CONSTRAINT web_push_jobs_kind_check,
    ADD CONSTRAINT web_push_jobs_kind_check CHECK(kind IN ('activity','following','recommendations','reminders','test','message')),
    ADD COLUMN message_id bigint REFERENCES direct_messages(id) ON DELETE CASCADE;
CREATE INDEX web_push_jobs_message ON web_push_jobs(message_id) WHERE message_id IS NOT NULL;
CREATE FUNCTION enqueue_message_push() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO web_push_jobs(session_id,kind,message_id,available_at)
    SELECT s.session_id,'message',NEW.id,now()+interval '2 seconds'
    FROM web_push_subscriptions s JOIN sessions active ON active.id=s.session_id AND active.expires_at>now()
    JOIN accounts a ON a.id=s.account_id
    WHERE a.id=NEW.recipient AND coalesce((a.notice_preferences->>'all')::boolean,true)
      AND coalesce((a.notice_preferences->>'messages')::boolean,true);
    RETURN NEW;
END
$$;
CREATE TRIGGER enqueue_message_push AFTER INSERT ON direct_messages FOR EACH ROW EXECUTE FUNCTION enqueue_message_push();
