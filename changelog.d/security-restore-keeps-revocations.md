- Fix: restoring a backup removes the calendar feeds in it, as it already
  removed sessions, one-time links and API tokens. Before, a feed URL revoked
  after the backup was made worked again after the restore, and anyone holding
  it could read the expiry calendar without signing in. Users create their
  feeds again under Account after a restore. Found in a security review.
