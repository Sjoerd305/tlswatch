- Fix: anyone could fill the audit log, which is kept for a year, without
  signing in. Repeated sign-ins against a locked account, or from an address
  that is blocked, now write one `user.signin.failed` lockout entry per
  account every 15 minutes instead of one per request; the rest are only
  logged. A single sign-on callback with a replayed state and a made-up code,
  or on a provider that is not configured, is now only logged too;
  `user.signin.refused` is written only when the provider vouched for the
  account with a valid ID token. Found in a security review.
