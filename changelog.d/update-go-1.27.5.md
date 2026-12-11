- Security: tlswatch is built with Go 1.27.5 and `golang.org/x/net` v0.64.0, which fix flaws in
  `net/http`, HTTP/2, `mime/multipart` and `encoding/json` that tlswatch reaches (GO-2026-7037,
  GO-2026-7038, GO-2026-7039, GO-2026-7049, GO-2026-7051 and GO-2026-7052). `golang.org/x/crypto`,
  `golang.org/x/sys` and `golang.org/x/text` move up with them.
