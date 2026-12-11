- Fix: when an upgrade with the install script fails its health check, the
  database is now restored from the backup as the `tlswatch` user instead of
  as root. Before, root copied the backup to a fixed name in
  `/var/lib/tlswatch` and changed its mode and owner there, following any
  symbolic link the service user had put at that name, so a compromised
  service could have a file of its choosing overwritten and handed to it. A
  restore that fails now stops the script with a message naming the backup.
  Found in a security review.
