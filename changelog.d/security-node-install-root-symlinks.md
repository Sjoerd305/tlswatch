- Fix: running the node install command again on a machine no longer lets the node's own account
  steer root's writes. Before, the script wrote the binary and `tlswatch node enrol` wrote the
  credential into `/var/lib/tlswatch-node` while that account still owned it, so a compromised node
  could leave links there that made root overwrite or delete files elsewhere, or swap the binary root
  then ran; it also stopped the service only when it was active, not while it waited to restart. The
  script now stops the service in any state, takes the directory back for root, removes `bin` and a
  left-over `credential.new`, and hands the directory back only after the enrolment, and the
  enrolment never writes the credential through an existing file. Found in a security review.
