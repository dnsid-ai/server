-- Challenges, at most one per agent: the nonce the agent signs to prove it
-- holds its operational key. Deleted when answered. The row may outlive
-- the agent only if the agent is deleted directly; the registry never does.
CREATE TABLE challenges (
    fqdn       TEXT PRIMARY KEY NOT NULL,
    nonce      TEXT NOT NULL,
    issued_at  TEXT NOT NULL,
    expires_at TEXT NOT NULL
);
