- Fix: the CRL of a chain that does not verify, which is fetched only from a public address, is no longer
  fetched from a private address written in its NAT64 or 6to4 form, such as `64:ff9b::a00:1` for `10.0.0.1`.
  On a network with such a gateway, whoever runs a monitored endpoint could otherwise point the server at a
  host inside it. The operations guide now also says that a restore lets a node that was deleted, rejected or
  given a new credential after the backup connect with its old one again, and what to do about it.
