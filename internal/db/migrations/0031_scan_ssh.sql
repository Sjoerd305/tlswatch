-- Discovery finds SSH servers too (see the specification, "Network
-- scan"): a result with protocol 'ssh' has no certificate, and software
-- holds the server's identification line ("SSH-2.0-OpenSSH_9.9").
ALTER TABLE scan_results ADD COLUMN software TEXT NOT NULL DEFAULT '';
