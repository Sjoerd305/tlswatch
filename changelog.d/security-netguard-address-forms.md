- Fix: alert channels and sign-in providers can no longer reach a link-local IPv6 host given with
  a zone, such as `http://[fe80::1%25eth0]/`; the zone hid the address from the check, and an
  address that cannot be judged is now refused instead of allowed. The link-local and metadata
  rule for channels and providers, and the loopback and link-local rule for targets, scans and
  CRLs, now also cover the IPv6 forms that a NAT64 or 6to4 gateway forwards to such an IPv4
  address (inside `64:ff9b::/96`, `64:ff9b:1::/48` or `2002::/16`, such as `64:ff9b::a9fe:a9fe`
  for the cloud metadata address), so a network with such a gateway does not open a way around
  them. Found in a security review.
