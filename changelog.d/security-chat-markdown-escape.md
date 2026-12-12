- Fix: Discord and Microsoft Teams alerts show certificate fields and target names as they are. A monitored server
  could choose a certificate subject such as `[Renew certificate](https://evil.example)` and have it appear as a
  disguised link, or as bold or hidden text, in a trusted alert. Discord messages now escape Markdown characters (URLs
  keep working, with those characters percent-encoded), and Teams cards break Markdown link syntax with an invisible
  word joiner. Found in a security review.
