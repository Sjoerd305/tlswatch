- Fix: the install script writes `/etc/tlswatch.env` readable only by root and the group
  `tlswatch` (mode 0640) instead of by every user on the host, since it may hold secrets such
  as `TLSWATCH_METRICS_TOKEN`. An upgrade with the script sets an env file that every user can
  read to the same and says so; its contents stay as they are. Found in a security review.
