- Fix: a target whose chain does not verify can no longer hold back the daily CRL fetch for other targets
  when its certificate comes from the same CA either, such as an expired certificate or one for another host
  name. The CRL of such a chain is fetched without the proxy and only from a public address, so that fetch can
  fail where the others' works; the failure then counted for all of them, and a revoked certificate could go
  unnoticed for as long as it kept failing. Migration `0033_crl_unverified` adds the column that tells the
  attempts apart. Found in a security review.
