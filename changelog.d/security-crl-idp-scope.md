- Fix: A CRL whose issuing distribution point limits it to CA certificates, attribute certificates or some
  revocation reasons, marks it indirect, or names its partition without a URL is now refused, like a CRL for
  another partition. Before, such a CRL from the leaf's own CA, served in place of the real one on a plain
  `http://` fetch, was taken as the full CRL, so a revoked leaf showed as not revoked. Found in a security review.
