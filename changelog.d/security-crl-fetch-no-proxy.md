- Fix: a node fetches a CRL directly, never through `HTTPS_PROXY` or `HTTP_PROXY`, as it
  probes, and the server does the same for the CRL of a chain that did not verify. Through a
  proxy, the node's allowlist and local-address rule, and the server's public-address rule,
  were checked against the proxy's address instead of the CRL host, so the server could have a
  node fetch any URL its proxy reached, and an endpoint's operator could have the server's
  proxy request internal addresses. A trusted chain's CRL is still fetched through the
  server's proxy. Found in a security review.
