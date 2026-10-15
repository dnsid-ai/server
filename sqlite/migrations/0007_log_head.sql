-- Where each agent's lifecycle stream in the transparency log ends: how
-- many entries it holds (the next entry's seq), the latest entry's log
-- index, logical event id and entry hash. Agents from before this
-- migration have an empty stream.
ALTER TABLE agents ADD COLUMN log_seq INTEGER NOT NULL DEFAULT 0;
ALTER TABLE agents ADD COLUMN log_index INTEGER NOT NULL DEFAULT 0;
ALTER TABLE agents ADD COLUMN log_event_id TEXT NOT NULL DEFAULT '';
ALTER TABLE agents ADD COLUMN log_entry_hash TEXT NOT NULL DEFAULT '';
