-- Whether the agent hosts its own operational key (step 13.1). 0 is a
-- managed agent, which every agent before this migration was.
ALTER TABLE agents ADD COLUMN self_managed INTEGER NOT NULL DEFAULT 0;
