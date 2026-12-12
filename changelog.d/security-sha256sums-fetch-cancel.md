- Fix: a client that closed its connection to `GET /agent/v1/release/sums` or
  `GET /agent/v1/download/<os>/<arch>` while the server was fetching the signed
  `SHA256SUMS` of its release cancelled that fetch, and the server then answered
  every node download and update with an error for a minute. The fetch now runs
  on its own, for at most 30 seconds, whoever started it. Found in a security
  review.
