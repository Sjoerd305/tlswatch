- Fix: a node's TLS probe results are now checked as its SSH results already
  were. A result whose address is not an IP address is refused, error
  messages, versions and cipher names are clipped and lose their control
  characters, and the lists of version and suite names have a limit, so a
  compromised node can no longer store megabytes of text or misleading
  addresses in the check history. Found in a security review.
