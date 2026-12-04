-- One endpoint may be several targets, told apart by name, so the same
-- server can be checked against different CA bundles, thresholds,
-- channels or nodes. Names compare without regard to case.
DROP INDEX targets_endpoint;
CREATE UNIQUE INDEX targets_endpoint_name ON targets(host, port, protocol, servername, name COLLATE NOCASE);
