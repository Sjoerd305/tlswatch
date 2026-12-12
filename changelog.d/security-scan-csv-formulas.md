- Fix: the CSV report of `tlswatch scan` puts an apostrophe before a server name,
  subject, issuer, SAN list, finding or SSH software line that starts with `=`,
  `+`, `-`, `@`, a tab or a carriage return, as the CSV exports of the UI
  already did, so a host in the scanned range can no longer plant a formula
  that runs when the report is opened in a spreadsheet. Found in a security
  review.
