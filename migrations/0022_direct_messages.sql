CREATE TABLE direct_messages (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    sender uuid NOT NULL REFERENCES accounts ON DELETE CASCADE,
    recipient uuid NOT NULL REFERENCES accounts ON DELETE CASCADE,
    request uuid NOT NULL,
    payload bytea NOT NULL,
    attachment bytea,
    sent timestamptz NOT NULL DEFAULT clock_timestamp(),
    seen boolean NOT NULL DEFAULT false,
    UNIQUE(sender,recipient,request),
    CHECK(sender<>recipient)
);
CREATE INDEX direct_thread ON direct_messages(least(sender,recipient),greatest(sender,recipient),id DESC);
CREATE INDEX direct_incoming ON direct_messages(recipient,sender,id DESC);
CREATE INDEX direct_unseen ON direct_messages(recipient,sender,id) WHERE NOT seen;
