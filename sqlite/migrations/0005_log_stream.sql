-- Each agent's lifecycle stream in the transparency log, the fragment of
-- its record's lr tag. Assigned at registration; agents from before this
-- migration have none and get no record until one is assigned.
ALTER TABLE agents ADD COLUMN log_stream TEXT NOT NULL DEFAULT '';
