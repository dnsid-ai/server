-- API keys, one row per key. Only the hash of the key is kept; the server
-- finds a presented key by hashing it, so the hash is unique and indexed.
-- The role is the name the server gives the key's authority.
CREATE TABLE api_keys (
    id         TEXT PRIMARY KEY NOT NULL,
    name       TEXT NOT NULL DEFAULT '',
    role       TEXT NOT NULL,
    hash       BLOB NOT NULL UNIQUE,
    created_at TEXT NOT NULL
);
