- Fix: a certificate with more than 100 names no longer escapes the CAA check on a domain watch. An issuance
  keeps at most 100 names, and these used to be the first 100 in the log's list, so a certificate whose
  watched names came after a hundred others was recorded as permitted and never opened `caa_violation`.
  The names under the watched domain are now kept first, for crt.sh and Cert Spotter alike, including
  Cert Spotter entries that carry the certificate. Found in a security review.
