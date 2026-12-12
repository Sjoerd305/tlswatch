- Fix: a CRL past its next update, or issued more than an hour in the future, is now refused
  like one with a bad signature, also on the first fetch of a URL. Before, an expired CRL that
  the CA had signed before a leaf was revoked could be replayed on a plain `http://` fetch and
  stored as the current list, so the revoked leaf showed as not revoked. Found in a security
  review.
