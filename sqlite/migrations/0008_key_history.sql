-- When each agent's current operational key became current, and the keys
-- it had before as a JSON array of {"jwk", "since"}, oldest first, kept
-- after a rotation. Agents from before this migration have no history and
-- get their creation time as the key's start on their next write.
ALTER TABLE agents ADD COLUMN key_since TEXT NOT NULL DEFAULT '';
ALTER TABLE agents ADD COLUMN key_history BLOB NOT NULL DEFAULT '[]';
