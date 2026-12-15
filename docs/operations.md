# Operations guide

## First start

`tlswatch serve` needs no configuration. On first start it creates the data directory and generates `secret.key` (mode 0600) next to the database. While no account exists, every page leads to a setup screen where you create the first admin with your own e-mail address and password; you are signed in right after. Do this before the port is reachable by others: until then, whoever opens tlswatch first becomes admin. For scripted installs, `tlswatch create-admin -email you@example.org` creates the admin from the command line and shows a one-time password link on the terminal instead (`-out FILE` writes it to a file, mode 0600, for a script that captures stdout).

Then, in the browser:

1. **Settings › General**: the public URL (used in alert links and as the Google redirect), the time zone, and "behind a reverse proxy" when one terminates TLS in front of tlswatch.
2. **Settings › Channels**: an SMTP relay (host, port, STARTTLS / implicit TLS / none, username, password, sender, recipients) and/or a Telegram bot (token from @BotFather, chat IDs). Under "More types": a Slack incoming webhook (Mattermost and Rocket.Chat take the same), a Discord channel webhook, an ntfy topic (server, topic, optional access token), or a webhook of your own (URL, optional signing secret). Use **Test** on each.
3. **Settings › Sign-in** (optional): Google client ID and secret, and a Workspace domain, or another OpenID Connect provider. Register the redirect URI shown there. Use your organisation's own tenant as the issuer, not a shared or public one: tlswatch accepts an e-mail address the provider does not mark as verified, because Entra ID never does, so a provider where people can set any address could let one claim a user who has not signed in yet.
4. **Settings › Users**: invite people. Password users get a one-time link (mailed through the first SMTP channel when there is one and the Public URL under Settings › General is set; otherwise you pass the link on yourself); Google users just sign in.
5. **Targets › Add target**.

## Without Docker

On Linux with systemd, the install script on every release sets tlswatch up as a service:

```sh
curl -fsSL https://github.com/sjoerd305/tlswatch/releases/latest/download/install.sh | sudo sh
# a fixed release:                     … | sudo sh -s -- --version vX.Y.Z
# and create the first admin as well:  … | sudo sh -s -- --admin-email you@example.org
```

Read it first with `curl -fsSL …/install.sh | less`; its SHA-256 is in the release's signed `SHA256SUMS`. It runs on amd64, arm64 and armv7, fetches with `curl` or `wget`, and installs releases from v0.1.6 on. It downloads the binary with `SHA256SUMS` and checks the SHA-256; with OpenSSL 3 or newer it also checks `SHA256SUMS.sig` against the release key built into the script, and without it says that only the checksum was checked. Without systemd, or on another system, follow the same layout by hand: `scripts/tlswatch.service` in the repository (also on every release) is the unit the script writes.

What it puts where:

| Path | What |
| --- | --- |
| `/usr/local/bin/tlswatch` | The binary, owned by root; the server does not update itself |
| `/var/lib/tlswatch/` | The database and `secret.key`, mode 0700, owned by the system user `tlswatch` |
| `/etc/tlswatch.env` | Sets only `TLSWATCH_DB=/var/lib/tlswatch/tlswatch.db`; the other environment overrides are listed there commented out, since every setting is made in the UI. Mode 0640, owned by root and the group `tlswatch`, since it may hold secrets such as `TLSWATCH_METRICS_TOKEN`; an upgrade sets an env file that every user can read to the same |
| `/etc/systemd/system/tlswatch.service` | Runs `tlswatch serve` as `tlswatch` with the env file, restarted when it stops, with the file system read-only except `/var/lib/tlswatch`, no capabilities and no new privileges |

tlswatch listens on `127.0.0.1:8080`, as it always does. With `--admin-email` the script runs `tlswatch create-admin` and writes the one-time password link to `/var/lib/tlswatch/admin-link` (`sudo cat` it, then delete it), so the setup screen is never open to whoever reaches the port first; without it, open the setup screen right away. When the reverse proxy runs on another host, set `TLSWATCH_LISTEN=0.0.0.0:8080` in `/etc/tlswatch.env`, allow only the proxy to that port, and see [API access and reverse proxy](#api-access-and-reverse-proxy) for **Behind a reverse proxy** and **Trusted proxies**. Restart after changing the env file: `sudo systemctl restart tlswatch`. The script writes the unit again on every upgrade, so change it with a drop-in (`sudo systemctl edit tlswatch`), for example a `ReadWritePaths=` for a backup directory elsewhere; the env file is yours once written and an upgrade leaves it alone.

**Commands.** Run the `tlswatch` commands as the user `tlswatch` with the env file loaded, never as root: root's shell does not read `/etc/tlswatch.env`, so `backup` would look for `./data`, `create-admin` would make a new, empty database there, and `rotate-key` would leave a `secret.key` the service cannot read.

```sh
sudo -u tlswatch sh -c 'set -a; . /etc/tlswatch.env; exec tlswatch backup /var/lib/tlswatch/manual.db'
```

**Upgrading.** Run the same command again, with `--version` for a fixed release. When the service exists, the script stops it, writes `before-<version>.db` next to the database with `tlswatch backup`, swaps the binary, starts the service and waits up to two minutes for `tlswatch healthcheck`. When the new version does not become healthy, it puts the old binary back, restores the database from that backup (the new version migrated it at start, and an older binary refuses a newer schema) and starts the old version; the reason the new one failed is in `journalctl -u tlswatch`. A release older than the one installed is refused for the same reason. Remove old `before-*.db` files when you no longer need them.

**Uninstalling.** `… | sudo sh -s -- --uninstall` removes the service and the binary and keeps `/var/lib/tlswatch` and `/etc/tlswatch.env`, so installing again carries on with the same data. `--purge` removes those and the user `tlswatch` too.

## API access and reverse proxy

Create a personal API token under Account and send it as `Authorization: Bearer <token>` to `/api/v2`. A valid token has its own limit of 10 requests per second with a burst of 100, across all addresses using that token. Other clients sharing its address cannot exhaust this per-token budget without possessing the token.

When someone leaves, disable their user under Settings › Users as well as removing them at the identity provider. tlswatch does not ask the provider about a user between sign-ins, so their API tokens and sessions keep working until they next try to sign in (refused when the role claim puts them in no role group, which then revokes both) or until the user is disabled here.

Missing or invalid credentials share a separate budget per client IP. The first 20 failures receive `401` with `WWW-Authenticate`; further failures receive `429` with `Retry-After`. One failure slot returns every 30 seconds. Valid tokens continue working while this address budget is exhausted, subject to their own limit and role. Successful requests do not reset the failure budget. Expired or revoked tokens and tokens belonging to disabled users count as failures. Browser sessions and nodes use their own authentication paths.

For `429`, follow `Retry-After` before retrying. The response message distinguishes a token's own request limit from an address's failed-authentication limit. For `401`, check the token and header rather than repeatedly retrying unchanged credentials. A `503` while checking a token indicates a service or database problem; it does not count as an invalid credential.

Enable **Settings › General › Behind a reverse proxy** only when a trusted proxy supplies the forwarded headers. Restrict access to the backend port to that proxy, using a loopback binding or a firewall. tlswatch uses the rightmost entry in `X-Forwarded-For` when that entry is a valid IP, falling back to the connection's peer address otherwise; the proxy must overwrite the client-supplied value or append the verified client address as its rightmost entry. It must also set `X-Forwarded-Proto` from the connection it terminates. Do not allow an untrusted client to reach the backend directly with trusted forwarded headers. Without proxy trust, tlswatch uses the connection's peer address, so all clients through one proxy share an IP failure budget; valid API tokens still work.

A plausible bearer token requires a database lookup even when its address is blocked, so that valid tokens remain usable. The failed-authentication budget does not cap these lookups. For internet-facing instances, configure request/concurrency limits and timeouts at the proxy for the expected traffic; allow for multiple legitimate integrations sharing an address. Token revocation, account status and role changes are checked on each authenticated request.

### Example proxy configurations

tlswatch listens on `127.0.0.1:8080` by default; the proxy terminates TLS and forwards to it. Three things matter beyond a plain forward: the forwarded headers (and **Behind a reverse proxy** switched on, or `TLSWATCH_BEHIND_PROXY=true`), a read timeout above the 55 seconds nodes hold `GET /agent/v1/jobs` open, and room for a backup upload (1 GB at most) and its download, which may take minutes. Set the public URL to the address the proxy serves. If tlswatch can also be reached other than through the proxy (the container port published on the host, say), list the proxy's address under **Trusted proxies** (`TLSWATCH_TRUSTED_PROXIES`), so a client connecting directly cannot set its own address and scheme in forwarded headers; behind a chain of proxies, list them all.

Caddy, which gets and renews its own certificate:

```caddyfile
tlswatch.example.nl {
	reverse_proxy 127.0.0.1:8080 {
		# Caddy sets X-Forwarded-For and X-Forwarded-Proto itself.
		transport http {
			read_timeout 30m
			write_timeout 30m
		}
	}
	request_body {
		max_size 1GB
	}
}
```

nginx:

```nginx
server {
    listen 443 ssl;
    listen [::]:443 ssl;
    server_name tlswatch.example.nl;
    ssl_certificate     /etc/letsencrypt/live/tlswatch.example.nl/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/tlswatch.example.nl/privkey.pem;

    client_max_body_size 1g;          # backup restore
    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $remote_addr;   # overwrite, never append the client's value
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_read_timeout 30m;       # node long-polls (55 s) and backup transfers
        proxy_send_timeout 30m;
        proxy_request_buffering off;  # stream a restore instead of spooling it
    }
}
```

With Docker, publish the port on loopback only (`127.0.0.1:8080:8080`) so the proxy is the one way in. A Cloudflare Tunnel or another tunnel works the same way: point it at `http://127.0.0.1:8080`, switch on proxy trust only when the tunnel sets `X-Forwarded-For` to the client, and check its own limits on request size and duration for restores.

## Environment overrides

Only `TLSWATCH_LISTEN`, `TLSWATCH_DB`, `TLSWATCH_SECRET_KEY_FILE`, `TLSWATCH_LOG_JSON`, `TLSWATCH_DEBUG`, `TLSWATCH_ACCEPT_NEW_KEY` (below), `TLSWATCH_DEMO` (see Running a public demo) and, in the image, `TLSWATCH_CONTAINER` are read before the database opens. These override a UI setting and make it read-only there:

| Variable | UI setting |
| --- | --- |
| `TLSWATCH_BASE_URL` | General › Public URL |
| `TLSWATCH_BEHIND_PROXY` | General › Behind a reverse proxy |
| `TLSWATCH_TRUSTED_PROXIES` | General › Trusted proxies (addresses or CIDR ranges, separated by spaces or commas) |
| `TLSWATCH_ALLOW_LOCAL` | General › Allow loopback and link-local targets |
| `TLSWATCH_PUBLIC_DISCOVERY` | General › Allow discovery of public addresses |
| `TLSWATCH_SERVER_DISCOVERY` | General › Allow discovery scans from this server (`false`: scans run from nodes only; for a server in a hosting network) |
| `TLSWATCH_METRICS` | General › Serve Prometheus metrics |
| `TLSWATCH_METRICS_TOKEN` | General › Metrics token (16 characters at least) |
| `TLSWATCH_UPDATE_CHECK` | General › Check for new releases (`false`: never ask GitHub) |
| `TZ` | General › Time zone |
| `TLSWATCH_WORKERS` | Defaults › Concurrent probes |
| `TLSWATCH_RETENTION_DAYS` | Defaults › History retention |
| `TLSWATCH_GOOGLE_CLIENT_ID`, `TLSWATCH_GOOGLE_SECRET_FILE`, `TLSWATCH_GOOGLE_DOMAIN` | Sign-in › Google |

Values are checked against the same ranges as the UI (retention 7 to 3650 days, workers 1 to 256, booleans `true` or `false`, an absolute base URL, a readable secret file). An invalid value stops tlswatch at start with a message naming the variable. `TZ` is the exception: it is shared with the rest of the system, so an unknown zone is ignored.

## Backups and upgrades

- `tlswatch backup /backups/tlswatch-$(date +%F).db` writes a consistent copy while the server runs (SQLite `VACUUM INTO`). Run it daily from cron. It does not migrate or otherwise change the database it copies.
- Keep `secret.key` with the backups. Without it the database still works, but stored SMTP passwords, Telegram tokens, webhook URLs and secrets, the Google secret and the Cert Spotter API key must be entered again. A channel whose credentials cannot be decrypted is marked on Settings › Channels; its alerts fail until its credentials are entered again, and the other channels keep working. A Google secret or CT key that cannot be decrypted is marked on its settings page.
- A server that finds its database but not its key file refuses to start: that is a volume that did not mount, not a first start, and a fresh key would leave every stored credential unreadable. Mount the volume with the key; only when the key is really lost, start once with `TLSWATCH_ACCEPT_NEW_KEY=true` and enter the credentials again. A key file readable by other users is reported at start; make it mode 0600.
- To replace the key (for example after it was exposed), stop tlswatch and run `tlswatch rotate-key`. It re-encrypts the stored credentials, the sealed settings and the node install tokens under a new key in one transaction, then swaps the key file and keeps the old one as `secret.key.old-<time>`; keep that file as long as backups made with it, then delete it. The command refuses to run while tlswatch answers on `TLSWATCH_LISTEN`.
- Settings › Backup downloads the whole instance as one file encrypted with a passphrase: targets, history, findings, channels with their credentials, CA bundles, users, settings and the audit log. The secret key is not in it; the credentials inside are sealed under the passphrase. Keep the passphrase apart from the file.
- To restore, upload the file under Settings › Backup, or on the setup screen of a fresh installation (before any account exists), so moving to a new host needs no throwaway admin. The restore replaces everything in place while tlswatch runs, re-encrypts the credentials under the instance's own key and signs everyone out; API tokens and calendar feeds from the backup are dropped, so create them again; sign in with an account from the backup. Nodes stay enrolled with the credentials they had when the backup was made, so one you deleted, rejected or gave a new credential since then can connect with its old credential again: after the restore, go through Settings › Nodes and delete such a node, or use Rotate credential on its page. A discovery scan that is running is stopped by the restore; start it again afterwards. A copy written by `tlswatch backup` restores the same way without a passphrase, but its credentials are readable only when the instance has the `secret.key` it was made with. A backup from a newer tlswatch is refused; an older one is migrated.
- Upgrades are a binary swap. Migrations run at start, are forward only, and a binary refuses a database written by a newer version. See Upgrading below.
- `tlswatch version` (and `tlswatch_build_info` on `/metrics`) names the commit a build came from, also for an image built with `docker compose up --build`: `2026.10.15-5efacf7` while the repository has no tag, `v0.2.0-5-g5efacf7` five commits past one, `v0.2.0` on a release, and `-dirty` when the build had uncommitted changes. So "which version runs there?" is answered by that command on every instance.

## Upgrading

Once a day the server asks GitHub for the newest release (Settings › General › Check for new releases, on by default; `TLSWATCH_UPDATE_CHECK=false` switches it off). When a newer one exists, Settings › About says so with a link to its release notes, and About in the settings navigation is marked. The request goes to `api.github.com` through the outbound proxy and sends nothing about the instance; when the server has no route there, About shows why the check failed and nothing else changes. Upgrading stays your step:

Every release upgrades from every earlier one by replacing the binary or the image; CI tests this from the oldest release on every change. From 1.0 on, a minor or patch release keeps the REST API, the webhook payload, the metric names, `tlswatch check`, exports, backups and environment variables working as they were (see Compatibility from 1.0 in the specification). Fixes go into the latest release only, so stay on it.

1. **Read the changelog** from your version up. A line that starts with **Breaking** changes something a script, dashboard or alert rule may depend on; before 1.0 that can happen in any release, after it only in a major one.
2. **Make a backup** first: `tlswatch backup /backups/before-upgrade.db`, or Settings › Backup. A downgrade is not possible (an older binary refuses the newer database), so going back means restoring this backup with the old version.
3. **Replace and restart.**
   - Docker Compose: change the image tag (`ghcr.io/sjoerd305/tlswatch:v0.1.4`; pinning a version instead of `latest` decides when you upgrade), then `docker compose pull && docker compose up -d`.
   - Installed with the install script: run it again (see [Without Docker](#without-docker)); it takes the backup, swaps the binary and goes back to the old one and the backup when the new version does not become healthy.
   - Binary installed by hand: download the release and its `SHA256SUMS`, check it (`sha256sum -c --ignore-missing SHA256SUMS`; `SHA256SUMS.sig` is signed with the release key, see SECURITY.md), stop the service, replace the file, start it.
4. **Check** that `/healthz` answers 200, `tlswatch version` (or `tlswatch_build_info`) names the new version, and the overview looks as before. The migrations ran at start, each in its own transaction.
5. **Nodes** follow on their own when Settings › Nodes keeps them on the server's version (the default): one at a time, only to signed releases. A node in a container is updated by pulling its image with the same tag.

If the new version does not start, its log names the reason: most often a migration that failed (the database stays at the last migration that completed, and the old version refuses it, so restore the backup to go back; report the log) or a missing `secret.key` after a volume change (see Backups and upgrades).

## Monitoring tlswatch

`GET /healthz` answers 200 with JSON (`database`, `scheduler_running`, `last_check`, `backlog`, `overdue_s`) and 503 when the database is unreachable, the scheduler stalled, or the oldest due check has waited more than an hour (`overdue_s` > 3600: workers stuck or too few). `tlswatch healthcheck` calls it on `TLSWATCH_LISTEN` and exits non-zero when it is not 200; the Docker image uses it as its `HEALTHCHECK`.

With *Serve Prometheus metrics* on (Settings › General, or `TLSWATCH_METRICS=true`), `GET /metrics` with `Authorization: Bearer <token>` (the token is shown under Settings › General once metrics are on, or set by `TLSWATCH_METRICS_TOKEN`; in Prometheus: `authorization: { credentials: <token> }`) returns `tlswatch_targets{status}`, `tlswatch_findings_open{severity}`, `tlswatch_alerts{state}`, `tlswatch_certificate_not_after_timestamp_seconds{target,endpoint}`, `tlswatch_targets_by_grade{grade}`, `tlswatch_target_grade{target,endpoint,grade}`, `tlswatch_ct_issuances{state}`, `tlswatch_ct_last_poll_timestamp_seconds{domain}`, `tlswatch_checks_total`, `tlswatch_audit_failures_total` (audit entries the database refused; each is in the server log), `tlswatch_scheduler_backlog`, `tlswatch_scheduler_overdue_seconds`, `tlswatch_scheduler_running`, `tlswatch_last_check_timestamp_seconds`, `tlswatch_build_info{version}` and `tlswatch_update_available` (1 when a newer release exists). It names every target and its weaknesses, which is why it takes the token and not, like `/healthz`, anyone who can reach it. Example alerts: `tlswatch_alerts{state="failed"} > 0` (a channel gave up), `tlswatch_update_available == 1` (time to upgrade).

Logs are JSON lines on stdout; set `TLSWATCH_LOG_JSON=false` for text and `TLSWATCH_DEBUG=true` for debug logging. Every response carries an `X-Request-ID`, which the log lines of that request repeat. Requests are logged at info level when they fail (status 400 or higher) or take at least 2 seconds, otherwise at debug level. Successful `/agent/` requests stay at debug level regardless of duration, including long polls and installation downloads. On shutdown tlswatch waits up to 15 seconds for running checks and alert deliveries.

### Credential URLs and logs

HTTP request logs mask node installation paths as `/agent/v1/install/[redacted]` (retaining a numeric protocol version) and calendar feed paths as `/calendar/[redacted].ics`. The same masking applies to error and panic logs, including failed methods, extra slashes, unknown versions and encoded paths. Malformed or deeply nested encodings receive a generic redacted path. Request ID, method, status and duration remain available. The actual request, install script and calendar feed are unchanged.

For a credential-bearing URL, free-form error values are replaced with the error's type and `[redacted: credential-bearing URL]`; panic stack details are withheld too. This prevents another field from repeating the token or an encoded URL. Query strings are not recorded by the request logger. URLs with `token` or OAuth credential parameters also withhold error/panic details; sign-in's `code` and `state` are sensitive under `/auth/`. Ordinary paths and errors, including findings filters such as `?state=open`, keep their diagnostic details. Authorization/Cookie headers and request/response bodies are not part of the HTTP request log.

Configure reverse proxies, load balancers, tracing systems and log collectors separately: application masking cannot change their access or error logs. Mask the installation and calendar path segments and remove sensitive query parameters such as `token`, `code` and `state`. A separately recorded full request line, original/escaped URL or query string can still expose the secret even if a normalized path field is masked. Where upstream redaction is unavailable, omit sensitive URL fields or exclude these routes from URL capture. Do not capture authorization headers, cookies, enrolment bodies or installation-script responses: the latter deliberately contain the real credentials needed by the node. Restrict access to log storage and avoid sharing credential URLs or installation commands in support bundles.

Upgrading does not sanitize existing logs. If a calendar URL has been exposed, revoke that feed under Account, create a replacement and update its subscribers; a feed has no fixed expiry while its owner remains enabled. An unspent installation token is valid for one hour. Replace an exposed, unspent installation command under Settings › Nodes before using it; generating a new command also revokes the node's current credential and requires re-enrolment. Once enrolment consumed a token it cannot be replayed. Check the machine awaiting confirmation before accepting it, since another holder could have enrolled first.

### Why did (or didn't) an alert go out?

Every check logs one `checked` line with the target, its `check_id` (also stored on the observations), the resulting `status`, and what changed: the findings `opened`, `escalated` and `resolved`, informational `events` (such as an automatic renewal), the kinds still `waiting` for the debounce, `alerts_queued`, the alerts held back because the finding is `below_floor` of a channel, and how many `channels` the target alerts to. Delivery logs `alert delivered`, `alert delivery failed, will retry` or, after 24 hours, `alert delivery given up`, each with the channel and the alert IDs. A delivered alert records how it went out: the SMTP `Message-ID` (to find it in the relay's logs), for Telegram `chat:message_id` per chat, for Discord and ntfy the message ID they returned, and for a webhook the `ref` the payload carried; Slack returns nothing to record. The finding's timeline shows it when you hover the delivery state.

## Networks

tlswatch probes from where it runs. Internal addresses must be reachable from that host, through a route or from a node (below). Hosts without an IPv6 route skip AAAA records (noted on the target, not reported as unreachable).

IPv6: an address behind a name is probed only when the host has an IPv6 route; otherwise its AAAA records are skipped and the target says so. A server without IPv6 therefore never sees a stale certificate on the IPv6 side of a dual-stack name, which is where half of the visitors may land. In Docker a container has no IPv6 even on a host that does, until it is switched on: `"ipv6": true` (with a `fixed-cidr-v6`) in `/etc/docker/daemon.json`, or `enable_ipv6: true` on the Compose network. A node on a network with IPv6 covers it otherwise.

In a hosting network, switch off discovery scans from the server (`TLSWATCH_SERVER_DISCOVERY=false`, which an instance's admins cannot switch back): the private ranges there are the provider's, and a provider's abuse detection reports a server that walks address ranges. Discovery then runs from nodes inside the networks it is for.

## SSH targets

A target with protocol `ssh` (port 22 unless you say otherwise) watches an SSH server's host keys and the algorithms it offers. No SSH server is checked unless you add such a target; a discovery scan looks for them on port 22 unless you give it other ports (below).

What the server sees: per check and per address, one connection that reads the server's algorithm list and one per host key type it offers (usually two or three), one after the other, each closed before authentication. tlswatch sends no user name and tries no login. OpenSSH logs each as `Connection closed by <address> port <port> [preauth]`, from the address of the tlswatch server or of the node that probes the target. No login fails, so a tool that bans addresses for failed logins normally leaves them alone; one set to count every disconnect before authentication (fail2ban's `sshd` jail with `mode = aggressive`, for instance) may ban the probing address, so exempt it there (`ignoreip` in fail2ban). With the default interval that is a handful of connections a day.

The first check pins the keys it reads. If you would rather not trust the first check, enter the keys under "Pinned host keys" on the target form before it runs: on the SSH server, `for f in /etc/ssh/ssh_host_*_key.pub; do ssh-keygen -lf "$f"; done` prints one line per key that can be pasted as it is. After a planned key replacement the target shows "host key changed"; confirm it on the Findings page to take the new keys as the pin.

The algorithms that are reported are those on the list under Settings › Defaults › SSH targets. You pick it by family rather than by name: the broken ones (no encryption, RC4, single DES, the 1024-bit Diffie-Hellman group, DSA) and CBC ciphers, MD5 MACs and SHA-1 group exchange are ticked to begin with. Tick the old but common families (SHA-1 signatures as in `ssh-rsa`, SHA-1 MACs, SHA-1 key exchange) for a stricter policy, or give one target its own list on its form, for the old switch that cannot do better; on an existing target the form tags the families its server offers, so you see what a box would report. Anything the families do not cover goes under Other names, where `*` stands for any characters.

An SSH target also gets a grade, A to F, next to its offered algorithms and in the grade column of the targets list. It sorts servers by how well they are configured without alerting: a server that only offers SHA-1 next to better algorithms is a B with no finding. A C for Terrapin (CVE-2023-48795) goes away once the server offers strict key exchange, which OpenSSH 9.6 and later do. Your dashboards on `tlswatch_target_grade` and `tlswatch_targets_by_grade` now include SSH targets, so filter on the target if a panel should show TLS only.

Discovery finds SSH servers too: port 22 is one of the default ports, and an SSH server on any other port of the scan is found as well. Every SSH server logs the connection, and a sweep of a range on port 22 can look like the start of a brute-force attempt to fail2ban and to intrusion detection: exempt the address you scan from, or leave SSH out by filling in the ports without 22 (`-ports` for `tlswatch scan`). A scheduled scan keeps the ports it was saved with, so add `22` on the page of a schedule made before port 22 was a default. A node finds SSH servers from v0.2.0 on.

A target probed from a node needs a node of this version or later; an older one is refused when the target is saved, and updates itself as nodes do.

## Certificate Transparency

Domain watches (Domains in the navigation) ask an index of the Certificate Transparency logs what was issued for a name. The source is chosen under Settings › Certificate Transparency: Cert Spotter (api.certspotter.com; works without a key within its public rate limit, an API key raises it) or crt.sh. What leaves the server is the watched domain names, over HTTPS, to that service, and nothing else; the polls go from the server, never from a node. The default interval is an hour: both services are free and shared with everyone. Polls go one at a time, two seconds apart, spread over the interval; a failed poll (crt.sh answers 502 when it is busy) is retried after 15 minutes, or after what a 429 asked for. A source that answers nothing for a day opens one `ct_source_failed` finding per watch; the watch's page shows the last error. An unexpected certificate (one no target serves, or a renewal nobody deployed within two days) opens `unexpected_certificate` on the watch; acknowledge it on the Findings page or the domain page, or add the target that serves it, which resolves the finding on its next check. The names in unexpired certificates that no target covers are counted per watch on the Domains page and listed for all watches under Names without a target, where they are ticked and added as targets together; a name that needs no target (a host taken out of service, a wildcard) is ignored there, so that the list only holds what is still to do.

Each poll also looks up the watched domain's CAA record, by asking the name servers in `/etc/resolv.conf` directly (Go's resolver has no CAA queries). In a container that is the container's resolver; if it does not answer CAA queries, the domain page shows the lookup error and issuances are marked "CAA lookup failed" instead of being judged.

Revocation is checked through CRLs. Before a target's checks, the server fetches the CRL its certificate names (an `http://` URL on the CA's host, such as `http://r11.c.lencr.org/7.crl`) at most once a day per URL, so the server needs outbound HTTP, and HTTPS for the CAs that use it, to the CRL hosts of the certificates it watches; it uses `HTTPS_PROXY`, `HTTP_PROXY` and `NO_PROXY` like its other outbound connections, except for the CRL of a certificate whose chain did not verify, which is fetched directly so that only public addresses are reached; on a server whose only way out is a proxy, such a CRL is not fetched and the target shows `revocation_unknown`. A CRL that cannot be fetched or verified for three days (one past its next update counts as not verified, so check the server's clock if every CRL fails as expired) records `revocation_unknown` (info, never alerted) on the target, and its page shows the last error under Revocation. For a node target verified against a CA bundle the node fetches the CRL instead, inside its network, and the server verifies it: such a private CA's CRL needs to be reachable from the node, not from the server, and directly, as the node fetches it without its proxy so that its allowlist applies. Cached CRLs take room in the database by the number of revoked serials (a few MB for a large public CA, about 60 bytes per serial); of a CRL fetched only for a chain that does not verify, just the served leaves' serials are kept. One no certificate names for a week is pruned.

## Nodes

A node is `tlswatch node` on a host inside a network the server cannot reach. It connects out to the server and is never connected to; the schedule, results, findings and alerts stay on the server. Where the network allows a route in (a WireGuard or Tailscale subnet router, an SSH tunnel), that needs no node at all and is the first thing to try.

**The one firewall rule.** The node needs outbound HTTPS to the server's public URL (Settings › General), nothing else. It honours `HTTPS_PROXY` and `NO_PROXY` for its connection to the server; probes and CRL fetches connect directly. The server must answer on that URL over HTTPS with a certificate the node's host trusts; for a server on a private CA, add that CA to the host's trust store. The reverse proxy in front of the server needs no WebSocket or upgrade settings: a node's poll is an ordinary request held for up to 55 seconds, under the common 60-second proxy and load-balancer timeouts. An idle node uses a few megabytes a day.

> [!IMPORTANT]
> If a reverse proxy or load balancer in front of the server has a read or idle timeout under 60 seconds, raise it before you deploy a version with the 55-second poll, or polls will be cut off and nodes will keep reconnecting. For example: nginx `proxy_read_timeout 75s;`, HAProxy `timeout server 75s`, or the idle timeout of an AWS load balancer. Cloudflare's 100 seconds is enough.

**Installing.** The binary download on the server takes a node's credential or an unspent install token, so a machine needs the install command, not just the URL. Settings › Nodes › Add node shows one command to run as root on a host with systemd; it installs `/var/lib/tlswatch-node/bin/tlswatch`, `/etc/tlswatch-node.env`, the unit `tlswatch-node.service` and the system user `tlswatch-node`. The same screen has a Docker command and a manual one for hosts without systemd or root. The command holds a one-time token valid for an hour. It passes the token to `curl` on its standard input and to `docker` in its environment, never on a command line, so other users of the machine cannot read it in the process list; run the command as shown (`sudo` before `sh`, and for Docker, `docker` without `sudo` in front, since `sudo` drops the environment). Once the machine enrolled, the screen shows what it reported (hostname, system, addresses); confirm it and name it, and it can take targets ("Probe from" on the target form).

**Settings on the node** are flags or environment variables, read from `/etc/tlswatch-node.env` by the unit:

| Variable | Flag | Default | Purpose |
| --- | --- | --- | --- |
| `TLSWATCH_NODE_SERVER` | `-server` | | The server's public URL; `https://` unless `-insecure` |
| `TLSWATCH_NODE_DATA` | `-data` | `/var/lib/tlswatch-node` (`/data` in the image) | Directory of the credential file |
| `TLSWATCH_NODE_WORKERS` | `-workers` | `4` | Probes at once |
| `TLSWATCH_NODE_ALLOW` | `-allow` | empty: any | CIDRs the node may probe; whatever the server asks, others are refused |
| `TLSWATCH_NODE_ALLOW_LOCAL` | `-allow-local` | `false` | Allow loopback and link-local addresses (Settings › General must allow them too) |
| `TLSWATCH_NODE_TOKEN` | `-token` | | Install token: without a credential, enrol with it first (Docker) |
| `TLSWATCH_NODE_NO_UPDATE` | `-no-self-update` | `false` | Never replace the binary; the server shows "update failed" with that reason |
| `TLSWATCH_NODE_ALLOW_UNSIGNED_UPDATE` | `-allow-unsigned-update` | `false` | Also follow a development build of the server, which has no signed checksums |

Booleans take `true`/`false`, `1`/`0` or `yes`/`no`; a value that does not parse stops the node with a message naming the variable.

The allowlist and the local-address switch are the only probing settings that live on the node, so that whoever controls the server cannot widen them. The node page shows them read-only under Probe limits, with the file or flag they were read from on that node; the install script writes both commented out in `/etc/tlswatch-node.env`. After `systemctl restart tlswatch-node` the page shows the new list within a few minutes, and the change is in the audit log.

**When a node shows offline.** On the node: `systemctl status tlswatch-node` and `journalctl -u tlswatch-node` (one line per job, and why a poll failed). Typical causes: the service is stopped, the host cannot reach the server or does not trust its certificate, a proxy is needed, or the credential was revoked ("credential not accepted": rotate it on the node page and run the new command). The node's targets keep their last state and show "Waiting for node"; nothing alerts per target. After 10 minutes one `node_offline` finding opens, critical once a target is overdue by more than its interval, and it resolves with a recovery notice when the node polls again.

**Updates.** Nodes update themselves to the server's version, one at a time, and roll back when the new version does not reach the server within five minutes. A node takes only a release whose `SHA256SUMS` is signed by the tlswatch release key built into it; the server passes the signed list on and serves its own binary only when it is the released one, otherwise the node is sent to the GitHub release asset, which that machine must then reach. A node on a plain-http server (`-insecure`) or with `TLSWATCH_NODE_NO_UPDATE=true` never replaces its binary; a download that fails (a development server serving another platform, for example) is reported on the next poll and shown on the node row at once; this is automatic for release builds and can be switched off under Settings › Nodes. A node never goes back to a release older than the floor built into it (v0.1.6 for now): after rolling the server back further, install such nodes again by hand. A node in a container is updated by pulling the image tag of the server's version.

**Removing.** `curl -fsSL https://<server>/agent/v1/uninstall | sudo sh` on the machine. Do not run the node's binary as root (`sudo tlswatch …`): it belongs to the node's user, which can replace it. Nodes installed before this version have a link `/usr/local/bin/tlswatch`; running the install command again or `sudo rm /usr/local/bin/tlswatch` removes it. Delete the node under Settings › Nodes too; a node with targets offers to move them to the server.

## Running a public demo

`TLSWATCH_DEMO=/path/to/demo.json tlswatch serve` runs tlswatch as a public demo: nobody signs in, every visitor sees the targets, domains, certificates and findings read-only, and the sign-in, setup, account and settings pages lead back to the overview. On the first start the demo file fills the empty database; later starts leave the database as it is, so the history builds up. To start over, stop tlswatch, delete the database and start again.

The repository's `demo/demo.json` watches public endpoints only: healthy sites, mail and FTP over STARTTLS and implicit TLS, an IP address with a server name, a private CA through a CA bundle, a pinned self-signed certificate, the badssl.com hosts that are broken on purpose, a disabled target and a Certificate Transparency watch for badssl.com. `demo/compose.yaml` runs it:

```sh
cd demo && docker compose up -d     # http://127.0.0.1:8082/
```

Put the same reverse proxy with TLS in front as for any instance; a demo needs no channels, no public URL and no backups. Give the demo a database of its own: demo mode refuses to start on a database that has user accounts, so it cannot publish a real instance by mistake.

## Releasing

A release is a tag `vX.Y.Z` pushed to GitHub: the workflow builds the binaries, signs `SHA256SUMS` with the release key and publishes them with the image. The signing key is the repository secret `RELEASE_SIGNING_KEY` (the 64-hex-character Ed25519 seed); its public half is in `internal/node/release.go`, so every node checks what it is about to run against it. To make a new key pair, run `go run ./scripts/releasesign -keygen`, put the private key in the secret and the public key in that file in the same release; nodes on older builds then no longer accept releases signed with the new key and need a reinstall, so rotate the key only when it may have leaked.
