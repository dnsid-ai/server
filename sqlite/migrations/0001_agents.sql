-- Agents, one row per FQDN. Timestamps are RFC 3339 text in UTC with
-- nanoseconds, so they round-trip exactly and are readable in the file.
CREATE TABLE agents (
    fqdn               TEXT PRIMARY KEY NOT NULL,
    state              TEXT NOT NULL,
    operational_key    BLOB NOT NULL,
    revocation_reason  TEXT NOT NULL DEFAULT '',
    created_at         TEXT NOT NULL,
    updated_at         TEXT NOT NULL,
    last_transition_at TEXT NOT NULL
);
