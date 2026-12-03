-- The single sign-on account a user is bound to: the issuer and subject of
-- their first sign-in with their provider. A later sign-in with the same
-- e-mail address but another subject at that issuer is refused, so an
-- address someone else sets at the provider does not open the account.
ALTER TABLE users ADD COLUMN oidc_issuer TEXT NOT NULL DEFAULT '';
ALTER TABLE users ADD COLUMN oidc_subject TEXT NOT NULL DEFAULT '';
