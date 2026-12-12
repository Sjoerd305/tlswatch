- Fix: a restore under Settings › Backup (`POST /settings/backup/restore`) checks
  again, just before the database is replaced, that the session still exists and
  that its user is still an enabled admin. An upload may take up to 30 minutes,
  and before this an admin who was disabled, demoted or signed out in the
  meantime could still finish the restore and bring their account back. Found in
  a security review.
