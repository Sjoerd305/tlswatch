- Fix: a monitored endpoint whose chain does not verify can no longer hold back the daily CRL fetch for other
  targets that name the same CRL, nor push them to `revocation_unknown`: its attempts no longer touch a CRL cached
  for another issuer. Of a CRL fetched only for such a chain, tlswatch now keeps just the serials of the leaves that
  endpoint served, so a list of its own making cannot fill the database; migration `0032_crl_partial` adds the
  column that marks such a copy. Found in a security review.
