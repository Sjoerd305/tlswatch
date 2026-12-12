- Fix: the error of a STARTTLS target now holds at most the first 200 bytes of what the server said
  in its greeting or refusal, with control and non-ASCII characters replaced by `?`, as the SSH
  banner already was. A hostile SMTP, FTP, IMAP or POP3 server could before put escape sequences
  and up to about 400 KB per address and check into the stored observation, the target's error,
  the UI, the CLI and alerts. Found in a security review.
