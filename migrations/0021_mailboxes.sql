CREATE TABLE mailbox_managers (
    account_id uuid PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE
);
INSERT INTO mailbox_managers(account_id)
SELECT a.id FROM accounts a JOIN admin_roles r ON r.account_id=a.id
WHERE a.username='dev' AND a.deleted_at IS NULL AND NOT a.review_account;
CREATE TABLE mailboxes (
    id uuid PRIMARY KEY,
    account_id uuid REFERENCES accounts(id) ON DELETE SET NULL,
    local_part text NOT NULL UNIQUE,
    remote_id text,
    created_at timestamptz NOT NULL DEFAULT now(),
    CHECK (local_part ~ '^[a-z0-9][a-z0-9._-]{0,62}[a-z0-9]$')
);
CREATE INDEX mailboxes_account ON mailboxes(account_id);
CREATE TABLE mailbox_logins (
    digest text PRIMARY KEY,
    session_id text NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    mailbox_id uuid NOT NULL REFERENCES mailboxes(id) ON DELETE CASCADE,
    expires_at timestamptz NOT NULL DEFAULT now()+interval '60 seconds'
);
CREATE TABLE mailbox_sessions (
    digest text PRIMARY KEY,
    session_id text NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    mailbox_id uuid NOT NULL REFERENCES mailboxes(id) ON DELETE CASCADE,
    expires_at timestamptz NOT NULL DEFAULT now()+interval '8 hours'
);
