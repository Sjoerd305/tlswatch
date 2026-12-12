- Fix: the summary that `tlswatch scan` prints in the terminal now shows control characters in a
  certificate's subject, the server name taken from it and an SSH server's software as `?`. An
  endpoint in the scanned range could otherwise put escape sequences in its certificate to rewrite
  or hide lines of the summary, for example to make a critical endpoint look fine, or to change the
  terminal's title. The JSON, CSV and HTML reports are unchanged. Found in a security review.
