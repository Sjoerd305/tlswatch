-- A CRL fetched only for a chain that does not verify holds just the
-- serials of the leaves that chain served, not every serial it lists (see
-- the specification, "Checks, findings and severity", Revocation): such a
-- CRL is named by whoever runs the endpoint and says nothing of other
-- leaves. A chain that verifies fetches the full list again.
ALTER TABLE crls ADD COLUMN partial INTEGER NOT NULL DEFAULT 0;
