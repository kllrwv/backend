CREATE TABLE chat_deleted_requests (
    request_key text PRIMARY KEY,
    expires_at timestamptz NOT NULL DEFAULT (now() + interval '7 days')
);
CREATE INDEX chat_deleted_requests_expiry ON chat_deleted_requests(expires_at);
