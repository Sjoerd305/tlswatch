# tlswatch

tlswatch watches the TLS certificates that are actually served on your hostnames and IP addresses. It checks expiry, the chain of trust, the hostname and signature strength, notices when a certificate changes or a server still accepts TLS 1.0, can watch the host keys and algorithms of SSH servers too, and alerts by e-mail, Telegram, Slack (or Mattermost and Rocket.Chat), Discord, ntfy or a webhook before something expires. It is one self-hosted Go binary with a web UI and a SQLite file; nothing else to run.

**[Try the live demo](https://demo.tlswatch.nl/)**: read-only, no sign-in, watching public endpoints, including the badssl.com hosts that are broken on purpose. Website: [tlswatch.nl](https://tlswatch.nl/).

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/overview-dark.jpg">
  <img alt="The tlswatch overview: targets by state, the certificates expiring next and the open findings" src="docs/img/overview-light.jpg">
</picture>

- Any port, implicit TLS or STARTTLS (SMTP, IMAP, POP3, FTP, PostgreSQL, Microsoft SQL Server).
- Every address behind a name is probed, so the one stale node behind a load balancer is caught.
- SSH servers too, when you add them: host keys are pinned and a change is reported, and the algorithms a server offers are held against a list of disallowed ones. The probe stops before authentication.
- System store, private CA bundles, or pinned self-signed certificates.
- Let's Encrypt and other ACME renewals are recognised and not alerted.
- A daily test for SSL 3.0 and TLS 1.0 and 1.1, which a server on TLS 1.3 can still accept unnoticed, for export-grade, NULL, anonymous, DES, RC4, 3DES, RSA key exchange and CBC suites, and for the size of the Diffie-Hellman group, summed up in a configuration grade A to F per target with its reasons; switchable per target.
- The certificates the normal handshake does not see: the RSA certificate next to an ECDSA one (or the reverse) and the default served without SNI, each verified and alerted when it breaks the clients that get it. A must-staple certificate served without a good OCSP staple is critical.
- A certificate inventory: every certificate seen, where it is served, when it expires, exportable as CSV.
- Alerts on transitions, with reminders, recovery notices, acknowledgements (also in bulk) and an optional weekly digest. Mail has a plain-text and an HTML part.
- Live pages that update as checks land.
- **Nodes** probe from inside networks the server cannot reach: one install command, one outbound HTTPS rule, the node updates itself, only to releases signed with the tlswatch release key; the schedule, inventory and alerts stay in one place.
- **Certificate Transparency watching**: every certificate publicly issued for your domains, matched against what the targets serve; one that no target serves is a finding, a renewal on its way is not.
- Roles (viewer, operator, admin), local accounts with optional TOTP (required per role if you like), single sign-on through Google or any OpenID Connect provider (Entra ID, Keycloak, Authentik, Okta) with groups mapped to roles, an audit log.
- **Configured in the browser**: SMTP relays, Telegram bots, Slack (Mattermost, Rocket.Chat) and Discord webhooks, ntfy topics, your own webhooks, Google and OpenID Connect sign-in, thresholds and the public URL all live under Settings.
- **REST API** under `/api/v2` with personal API tokens (role-capped, hashed, revocable), described by a generated OpenAPI document at `/api/v2/openapi.json`, with a copy in [`docs/openapi.json`](docs/openapi.json).
- **Config as code**: export targets and domain watches as YAML and import them back through Add many, with a diff before anything is saved; CSV imports too.
- Encrypted backup and restore from the UI, also from the setup screen of a new installation.
- Optional Prometheus metrics at `/metrics`, behind a bearer token.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/target-dark.jpg">
  <img alt="A target in tlswatch: days until expiry, the configuration grade with its reasons, the certificate and the chain as served" src="docs/img/target-light.jpg">
</picture>

## How it compares

- **Uptime monitors** such as Uptime Kuma check the certificate of an HTTPS monitor as a side effect: one port, one address, expiry only. tlswatch probes every address behind a name on any port, including STARTTLS, and also checks the chain, the hostname and the server's TLS configuration.
- **Certificate Transparency monitors** such as certspotter tell you what was issued for your domains, not what your servers serve. tlswatch does both and matches the two, so a certificate nobody serves stands out and a renewal on its way does not.
- **Hosted certificate monitors** probe from the internet, so internal hosts are out of reach and your inventory lives with them. tlswatch runs on your own machine, and nodes reach the networks it cannot.
- **Renewal automation** such as certbot, cert-manager or the ACME client built into your proxy renews certificates; tlswatch checks the result independently, the way a client sees it, on every address and port the certificate should be on. It recognises ACME renewals so they do not alert, and tells you when a renewal did not arrive somewhere: a server that was not reloaded, a node behind a load balancer still on the old certificate, a copy on a mail server or appliance that nobody updated.

## Quick start

With Docker:

```sh
docker run -d --name tlswatch --restart unless-stopped \
  -p 127.0.0.1:8080:8080 -v tlswatch-data:/data \
  ghcr.io/sjoerd305/tlswatch:latest
open http://127.0.0.1:8080/    # create your admin account, then add targets and channels
```

Or with Compose:

```yaml
services:
  tlswatch:
    image: ghcr.io/sjoerd305/tlswatch:latest
    restart: unless-stopped
    ports:
      - "127.0.0.1:8080:8080"
    volumes:
      - tlswatch-data:/data

volumes:
  tlswatch-data:
```

Without Docker, on Linux with systemd, the install script sets tlswatch up as a service, and running it again upgrades:

```sh
curl -fsSL https://github.com/sjoerd305/tlswatch/releases/latest/download/install.sh | sudo sh
```

It puts the binary in `/usr/local/bin`, the data in `/var/lib/tlswatch` and the service in `tlswatch.service`; see [Without Docker](docs/operations.md#without-docker) for the layout, upgrades, uninstalling and the manual steps. To just try it from a release binary or this checkout, `make build && ./tlswatch serve` creates `./data/` and a secret key in the current directory.

The `compose.yaml` in this checkout builds the image from source: `docker compose up --build -d` and open http://127.0.0.1:8081/.

On first start, before any account exists, tlswatch shows a setup screen where you create the first admin with your own e-mail and password, or restore a backup from another installation. Do that right away, before exposing the port beyond localhost.

Try an endpoint from the command line first, no server needed:

```sh
tlswatch check portal.example.nl                 # exit code 0 ok, 1 warning, 2 critical
tlswatch check mail.example.nl:587 -protocol smtp
tlswatch check 10.0.0.5:443 -servername portal.example.nl -ca-file internal-ca.pem
tlswatch check bastion.example.nl -protocol ssh -host-keys bastion.keys
```

`check` prints JSON, including the old TLS versions and weak cipher suites each address still accepts and the grade that follows (`-no-config-test` skips that test).

Or a whole network: `scan` finds every TLS endpoint and SSH server in a range, checks each one the same way and writes a report, an HTML page in the style of the UI plus CSV and JSON, still without a server:

```sh
tlswatch scan 10.20.0.0/24                       # ports 443, 8443, 636, 993, 995, 465, 587, 5061, 22
tlswatch scan 10.20.0.0/24 192.168.10.5 -ports 443,8443 -ca-file internal-ca.pem -o intake
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/out" ghcr.io/sjoerd305/tlswatch:latest scan 10.20.0.0/24 -o /out/scan
```

Only scan networks you own or are allowed to scan. To keep watching what it found, run the server and add the endpoints under Targets › Discover.

## Configuration

Everything an operator changes is in the UI. The process itself needs at most these environment variables, all optional:

| Variable | Default |
| --- | --- |
| `TLSWATCH_LISTEN` | `127.0.0.1:8080` |
| `TLSWATCH_DB` | `./data/tlswatch.db` |
| `TLSWATCH_SECRET_KEY_FILE` | `secret.key` next to the database, generated on first start |
| `TLSWATCH_LOG_JSON` | `true` |
| `TLSWATCH_DEBUG` | `false` (debug logging) |
| `TLSWATCH_ACCEPT_NEW_KEY` | unset: a missing key file next to a database with sealed credentials stops the start |
| `TLSWATCH_DEMO` | unset: the path of a demo file runs a public, read-only demo without sign-in (see `demo/`; it runs [demo.tlswatch.nl](https://demo.tlswatch.nl/)) |

Settings that can also be pinned by environment (for containers and GitOps) are shown read-only in the UI; an invalid value stops tlswatch at start with a message naming the variable. See [docs/operations.md](docs/operations.md) and the [specification](docs/specification.md).

Put a reverse proxy with TLS in front before exposing tlswatch, then set the public URL and proxy trust under Settings › General. With proxy trust enabled, restrict backend access to that trusted proxy. See [API limits and reverse-proxy setup](docs/operations.md#api-access-and-reverse-proxy). If you use nodes, give the proxy a read and idle timeout of at least 60 seconds: a node's poll is held for up to 55.

## Backups

- **Settings › Backup** downloads the whole instance as one file encrypted with a passphrase, and restores such a file in place. Stored credentials are re-encrypted for the instance that restores it, so the file moves between hosts without the secret key.
- **`tlswatch backup PATH`** writes a plain database copy, safe while the server runs, for a nightly cron. Keep the secret key with it: stored SMTP passwords, Telegram tokens, webhook URLs, the single sign-on client secrets and TOTP secrets are encrypted with it. `tlswatch rotate-key` replaces the key with the server stopped.

## Commands

```
tlswatch serve                       run the web UI, scheduler and alerting
tlswatch create-admin -email ADDR    create an admin and print a one-time password link
                                     (-out FILE writes the link to a file instead)
tlswatch migrate                     apply database migrations (also done at start)
tlswatch backup PATH                 write a consistent copy of the database
tlswatch healthcheck                 exit 0 when the running server's /healthz is OK
tlswatch rotate-key                  re-encrypt stored credentials under a new secret key
tlswatch check HOST[:PORT] [flags]   probe one endpoint, print JSON, exit 0/1/2 by severity
tlswatch scan RANGE... [flags]       scan ranges, check every TLS and SSH endpoint, write HTML, CSV and JSON
tlswatch node [flags]                run as a probe node inside another network (enrol, uninstall)
tlswatch version                     print the version
```

## Development

```sh
make test     # the npm dependency check and node --test for the TypeScript helpers, go test -race for the rest
make run      # a throw-away instance on http://127.0.0.1:8080
make lint     # gofmt, go vet, govulncheck, gosec
```

The frontend is server-rendered `html/template` with small dependency-free TypeScript modules compiled by `tsc` (the only npm dependency). The compiled JavaScript in `web/static/js` is committed so `go build` works without Node. See [CONTRIBUTING.md](CONTRIBUTING.md) for the dependency rule and test expectations.

## Licence

MIT. IBM Plex fonts are under the SIL Open Font License, see `web/static/fonts/OFL.txt`.
