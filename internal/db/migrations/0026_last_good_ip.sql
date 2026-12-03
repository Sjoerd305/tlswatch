-- The address of each account's last good sign-in, kept across restarts,
-- and the failures in a row from that address alone. The lockout spares
-- that address until its own failures reach the hard cap, so failures from
-- elsewhere can never keep the owner out.
ALTER TABLE users ADD COLUMN last_good_ip TEXT NOT NULL DEFAULT '';
ALTER TABLE users ADD COLUMN trusted_failed INTEGER NOT NULL DEFAULT 0;
