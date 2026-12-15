-- Whether the last recorded attempt at a CRL was made for a chain that did
-- not verify (see the specification, "Checks, findings and severity",
-- Revocation). A chain that verifies does not wait a day on such an attempt
-- or count its failures, also when both name the same issuer.
ALTER TABLE crls ADD COLUMN unverified INTEGER NOT NULL DEFAULT 0;
UPDATE crls SET unverified = partial;
