- Fix: confirming a `certificate_changed` or `host_key_changed` finding now pins only the certificate or
  host key set that was shown. The finding panel and the bulk bar on the Findings page send the
  fingerprint they showed, and the API takes it as the optional `fingerprint` field of
  `POST /api/v2/findings/{id}/ack`; when a check has replaced it on the open finding since, the
  confirmation is refused and the pin stays. A host key set is also only pinned when the keys the last
  check read are the set the finding names. Before, someone able to serve a different certificate or
  key while a change finding was open could have it pinned by an operator confirming from an older
  page. Found in a security review.
