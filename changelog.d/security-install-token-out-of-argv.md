- Fix: the commands on Settings › Nodes › Add node and the install script no longer put the
  install token on a command line, where any user of the node's machine could read it in the
  process list while `curl`, `wget` or `docker` ran and enrol a node of their own with it first.
  `curl` now reads the token as an `Authorization: Bearer` header from its standard input, `wget`
  from a file only root can read, and the Docker command passes it to `docker` in its
  environment (`TLSWATCH_NODE_TOKEN=… docker run … -e TLSWATCH_NODE_TOKEN …`). For this the
  server answers `GET /agent/v1/install` with the token as a bearer token, and
  `GET /agent/v1/download/{os}/{arch}` takes it as one too; the URLs with the token in them
  keep working for commands copied before. The install script now needs `curl` or GNU wget.
  Found in a security review.
