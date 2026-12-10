# AGENTS.md

How work is done in this repository. Read it before changing anything; `CONTRIBUTING.md` holds the rules for outside contributors, and this file adds the way of working on top of it.

tlswatch is a self-hosted Go binary with a server-rendered web UI that monitors the TLS certificates actually served on a list of endpoints, and, as targets with protocol `ssh`, the host keys and algorithms of SSH servers. Module path and image: `github.com/sjoerd305/tlswatch`, `ghcr.io/sjoerd305/tlswatch`.

## Where things are

| Path | What |
| --- | --- |
| `cmd/tlswatch/` | `main` and the subcommands (`serve`, `check`, `scan`, `node`, `backup`, `migrate`, ...) |
| `internal/` | packages as described under Architecture in the specification (`check`, `probe`, `db`, `web`, `notify`, `node`, `sched`, ...) |
| `web/templates`, `web/ts`, `web/static` | Go `html/template` pages, TypeScript sources, compiled JS, CSS and fonts |
| `docs/specification.md` | the maintained specification: how tlswatch behaves today |
| `docs/operations.md` | the operations guide for people running it |
| `docs/openapi.json` | committed copy of the generated OpenAPI document |
| `design/README.md` | design direction and tokens |
| `CHANGELOG.md`, `changelog.d/` | the changelog, one line per change, newest first; lines of changes not released yet are files in `changelog.d/` |

## Commands

```sh
make build      # frontend (tsc) + CGO-free Go binary ./tlswatch
make test       # node --test, check-deps, go test -race ./...
make lint       # gofmt, go vet, staticcheck, govulncheck, gosec
make openapi    # rewrite docs/openapi.json after an intended API change
make run        # throw-away instance on http://127.0.0.1:8080, data in ./tmp/dev
```

Run `make lint test` before calling a change done. CI runs the same, plus an upgrade test from the oldest release (`internal/upgradetest`) and a check that the compiled `web/static/js` matches the TypeScript.

## Branches and releases

- `dev` is the working branch; `main` is what releases are tagged from. Work lands on `dev`, `dev` goes to `main` for a release, and `main` is merged back into `dev` afterwards.
- A change for a GitHub issue gets its own branch named after the issue (`1-restore-spinner...`), and the changelog line names the issue ("Asked for in issue #1").
- Releases are tags `vX.Y.Z` on `main`; the release workflow builds, signs and publishes them, with the version's section of `CHANGELOG.md` as the release notes. Before `dev` goes to `main`, `go run ./scripts/changelog -release X.Y.Z` on `dev` writes the fragments of `changelog.d/` into `CHANGELOG.md`. The owner tags releases; an agent does not.
- Commit and push only when asked.

## A change is complete when

Every behaviour change ships as one change containing all of these, not as follow-ups:

1. **Code** with **tests**: Go `testing` run with `-race`, handler tests against in-memory SQLite, `node --test` for pure TypeScript helpers. Authorisation changes extend the negative suite in `internal/web/web_test.go`.
2. **`docs/specification.md`** updated to describe the new behaviour. It is the source of truth for how tlswatch behaves, not a frozen plan. When a feature from "Planned after version 1" is built, its text moves into the behaviour sections in the same change.
3. **A changelog line** in a new file `changelog.d/<branch>.md`, not in `CHANGELOG.md` itself (`changelog.d/README.md` has the format): what changed for the user and why, ending with who asked for it when a user did. Fixes start with "Fix:". A change that breaks a covered interface (API, webhook payload, metrics, CLI, export, backups, env vars, nodes) starts with **Breaking**. `go test ./scripts/changelog` fails when a line is added to `CHANGELOG.md` under `## Unreleased`. If a tag was cut before an entry was written, add the entry as a fragment rather than into the tagged version.
4. **`docs/openapi.json`** regenerated with `make openapi` when an endpoint, body or response changed. Removing or renaming a field breaks clients; within a major version the API only gains.
5. **Compiled JS** in `web/static/js` committed together with the `web/ts` change.
6. **`docs/operations.md`** and `README.md` when operators or first-time users are affected.

## Rules that are easy to break

- **UI-first configuration.** Every setting lives in the database and on a Settings page. Environment variables are only optional overrides, shown read-only in the UI. Never add a required environment variable; only listen address, database path and secret key are bootstrap. Secrets are stored encrypted.
- **Dependencies.** Runtime Go dependencies are the standard library, `modernc.org/sqlite`, `golang.org/x/crypto` and `golang.org/x/oauth2`. npm is `typescript` only (`npm run check-deps`). Adding one needs a written reason and the owner's agreement.
- **Frontend.** Pages work without JavaScript. No inline styles or scripts (the CSP forbids them). Colours only through the tokens in `app.css`; colour means status and nothing else. No explanatory text in the UI beyond what is needed to fill in a field. Follow `design/README.md`.
- **No test or demo data in the binary.** Fixtures, seed data and realistic sample sets belong in tests or a scratch folder, never in `cmd/` or `internal/` as a subcommand or code path.
- **Ask before starting extra server instances** beyond `make run`.
- **Release signing key.** Nodes only accept updates signed by the Ed25519 key whose public half is in `internal/node/release.go`. Never commit the private seed (`tmp/` is ignored for this reason) and never change the public key except after a leak: older nodes would stop updating.
- **Compatibility.** Read "Compatibility from 1.0" in the specification before touching the API, webhook payload, metrics names, CLI output, export format, backups, env vars or the node protocol. Grade rules, the distrust calendar and default thresholds may tighten; stored settings are never changed by a release.
- **Scope.** "Left out on purpose" in the specification lists what is not wanted (status pages, uptime and login checks, SSH logins, certificates from files, keystores or Kubernetes secrets). SSH host keys and offered algorithms are in (issue #5); SSH beyond that is not. Do not propose new notification channel kinds unprompted.
- **SSH targets.** The SSH probe never authenticates: it closes the connection before user authentication and sends no user name, and no change may add a login. An SSH target has no certificate, so the certificate inventory, expiry, calendar and CT stay about TLS. The SSH grade has its own rules table and version (`SSHGradeRules` in `internal/check/ssh_grade.go`), separate from the TLS one; the disallowed-list checkboxes come from the same families, and a test keeps the two in step. Discovery scans port 22 by default (issue #14).

## Writing style

The project's prose (commits, changelog, specification, UI text) is plain English in full sentences, describing behaviour as the user sees it.

- Commit subject: one sentence saying what tlswatch now does, no `feat:`/`fix:` prefixes, e.g. "Duplicate on the target page opens Add target with its settings and an empty host and name".
- Changelog lines explain what changed, where in the UI, and why; routes, schema migrations and metric names are named exactly.
- British spelling as already used ("authorisation", "colour").
- Identifiers, routes and file names in backticks.

## Related

The product website is a separate static project in `../tlswatch-website`. It reuses the product's colour tokens and type, so a change to the tokens in `app.css` or `design/README.md` should be mirrored in its `css/site.css`.
