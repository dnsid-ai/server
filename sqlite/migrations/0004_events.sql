-- Lifecycle events, one row per transition. seq orders them across every
-- agent and is the paging cursor; AUTOINCREMENT keeps it strictly
-- increasing even if rows were ever deleted. The registry appends in the
-- same transaction as the transition it records.
CREATE TABLE events (
    seq         INTEGER PRIMARY KEY AUTOINCREMENT,
    fqdn        TEXT NOT NULL,
    type        TEXT NOT NULL,
    from_state  TEXT NOT NULL,
    to_state    TEXT NOT NULL,
    reason      TEXT NOT NULL DEFAULT '',
    actor       TEXT NOT NULL DEFAULT '',
    occurred_at TEXT NOT NULL
);
CREATE INDEX events_by_agent ON events (fqdn, seq);
