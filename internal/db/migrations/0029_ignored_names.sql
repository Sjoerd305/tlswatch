-- Names an operator has decided need no target: they leave "Names without
-- a target" on the Domains pages until restored. Kept by name, not by
-- watch, so a name is ignored under every watch that covers it.
CREATE TABLE ignored_names (
	name       TEXT PRIMARY KEY,
	ignored_by TEXT NOT NULL DEFAULT '',
	ignored_at INTEGER NOT NULL
);
