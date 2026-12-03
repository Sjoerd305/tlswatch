-- Where a self-signed target's pin came from: learned on the first check
-- by this server or a node (with its name), set by hand, or taken over by
-- acknowledging a changed certificate (with the user), and when.
ALTER TABLE targets ADD COLUMN pin_source TEXT NOT NULL DEFAULT '';
ALTER TABLE targets ADD COLUMN pin_by TEXT NOT NULL DEFAULT '';
ALTER TABLE targets ADD COLUMN pinned_at INTEGER NOT NULL DEFAULT 0;
