-- SSH targets (protocol 'ssh'): the host key set the target must serve
-- (JSON list of type, fingerprint and RSA size; where it came from is in
-- pin_source, pin_by and pinned_at), the set and the algorithms the last
-- check read (JSON), and the target's own disallowed list (one pattern per
-- line; NULL follows Settings > Defaults). An observation of an SSH target
-- holds what its address answered as JSON in ssh.
ALTER TABLE targets ADD COLUMN ssh_pinned TEXT NOT NULL DEFAULT '';
ALTER TABLE targets ADD COLUMN ssh_keys TEXT NOT NULL DEFAULT '';
ALTER TABLE targets ADD COLUMN ssh_algorithms TEXT NOT NULL DEFAULT '';
ALTER TABLE targets ADD COLUMN ssh_disallowed TEXT;
ALTER TABLE observations ADD COLUMN ssh TEXT NOT NULL DEFAULT '';
