# Phase D — Dashboard, Production, Settings, Attached Hosts

Planned: 2026-12-22 on the confirmed intent of the interview (`docs/intent/dashboard.md`).
Basis: `docs/spec/07-dashboard.md` (contract, section numbers are quoted below as
"§"), `docs/plan/fehlende-features.md` (Phase D; A1 and A2 reactivated in changed form),
`docs/spec/02-agenten-api.md`, `docs/plan/phaseC.md` (procedure of the passes).

Live systems: the two existing test servers — operator decision of 2026-12-22, no
third machine. `test-03` (`test-03.lan`) is the hosting host with the dashboard;
`test-04` (`test-04.lan`) is the agent machine and, from Pass 3, additionally a second
hosting installation with its own domain for attaching (checked on 2026-12-22: ports
80 and 443 free there, neither Docker nor Caddy installed, 4 GiB RAM, 18 GB free).

**Status 2026-12-22 (end of the first implementation run): Passes 1–5 implemented and verified
live on test-03 (test-04 attached); final oracle gate over Pass 3/4 done, its blockers repaired.**
Open by decision: S-D1 (operator's browser) and with it lane H0 (manifest registration,
FEAS-11); ACME/public operation until there is a real domain; the Pass-2/3/4 "can wait" lists
in `docs/plan/phase1-fortschritt.md`. No release published. Every pass ends
with `go vet ./...` and `go test ./...` exit 0, a live check where the pass touches the
platform, an oracle gate, a commit and a line in `docs/plan/phase1-fortschritt.md`. No
release is published without the operator's go-ahead.

**Start of a new session:** read the handover at the top of
`docs/plan/phase1-fortschritt.md`. This phase is implemented through Pass 5 (the
regression suite has 90 checks since the DER root was added, `full-function.sh`). Open:
the spike S-D1 with the operator in the browser — its result decides lane H0 (Pass 3,
„Registrieren" over GitHub's manifest flow, FEAS-11) — and the release decision.

## 0. Scope

| Item | Deliverable | Spec |
|---|---|---|
| D1 | Dashboard core: loopback listener, login with setup code, sessions, pages under `ai-ploy.<domain>` | §2, §3 |
| D2 | Settings API, live configuration, guarded switch for TLS, exposure and mTLS | §4.1 |
| D3 | Production as fourth environment: stable tags, promote by the operator, rollback, backups | §4.2, §4.3 |
| D4 | Environment logs, platform logs, downloads; audit filters and export | §4.4, §4.5 |
| D5 | Metrics per environment and per host, deployment history, export | §4.6 |
| D6 | Attaching further hosts; their projects and actions from the same pages | §4.7 |
| D7 | GitHub App registration from the dashboard (manifest flow, fallback form) | §4.8 |
| D8 | Installer flags, setup code and host line in the output, new `aiployd` commands | §8, §9 |
| D9 | Threat model, runbook, verification rows, release preparation | §7, §4 of this plan |

Not in this phase: cluster mode, multiple users, Prometheus endpoint, "Sign in with
GitHub", personal access token, DNS-01, agent access to production, streaming logs,
editing `aiploy.yaml` values in the dashboard, replacing the installer.

## 1. Design spikes (before Pass 1)

Throwaway setups on `test-03`; nothing of them is kept on the host. Scripts and
fixtures: `spikes/s-d/` (Caddy 2.11.9, Docker 29.10.2, systemd 257, 2026-12-22).

| # | Question | How | Decides |
|---|---|---|---|
| S-D1 | Does GitHub's flow to create an App from a manifest follow a `redirect_url` that is only reachable in the LAN with the platform's own CA? | Organization `ai-dok-test`, throwaway App created by the flow; as return an existing environment URL on test-03 (reachable without a client certificate, e.g. `https://<project>.dev.test-03.lan/`); success is the operator's browser landing there with `code` and `state` in the address. The operator logs in to GitHub in the browser (the only operator step before Pass 5) | Register button (D7) or paste form only |
| S-D2 | What does `docker stats --no-stream --format '{{json .}}'` cost and return for about 30 containers on Docker 29? | One call, timed, three times; output kept | Parser fixture of D5 and the sample interval (§4.6, default 60 s) |
| S-D3 | Can a switch that makes the platform unreachable be reverted by the daemon alone? | Throwaway Caddy on a high port; load a configuration that must fail (ACME for an unroutable name); revert over the admin socket on loopback, without a browser | State machine of the guarded switch (§4.1.2); live drill of OPS-11 |
| S-D4 | What does `journalctl` return on the host, and how fast? | `journalctl -u aiployd --since -24h -n 500 --no-pager -o short-iso` as root; the secret marker of SEC-08 must not appear | Format and limit of the platform logs (§4.4) |

**Results (2026-12-22):**

| # | Result |
|---|---|
| S-D1 | **Open** — the operator's browser login is needed (`spikes/s-d/sd1-manifest.html` has both form targets). It decides only lane H0 in Pass 3; every other lane runs without it. |
| S-D2 | 30 containers (18 of the platform, 12 spike containers, three of them under load): **2.15–2.39 s** per call, 30 JSON lines, exit 0 — fine for a 60 s interval. Keys: `BlockIO`, `CPUPerc` (`"0.00%"`), `Container` (64-hex id), `ID` (12-hex), `MemPerc`, `MemUsage` (`"<used> / <limit>"` in Docker units such as `372KiB / 4GiB`), `Name`, `NetIO` (`"<in> / <out>"`), `PIDs`. **The output carries no label**: the assignment to an environment needs a second call, `docker ps --no-trunc --format '{{.ID}}\t{{.Label "com.docker.compose.project"}}'`, joined over the container id. Compose projects on the host: `aiploy-<project>-<kind>` (base project: non-web services and cache) and `aiploy-<project>-<kind>-<slot>` (blue-green slot), branch environments `aiploy-<project>-dev-<slug>-<slot>`. Fixture (23 containers incl. two labelled spike containers): `spikes/s-d/fixtures/docker-stats.jsonl` and `docker-ps.tsv`. |
| S-D3 | **Yes.** `/load` of a configuration whose certificate cannot be obtained (ACME against an unroutable directory and against Let's Encrypt staging for a name that does not resolve) answers **200 in 0.01 s**: Caddy accepts it, the failure is asynchronous (`tls.obtain: could not get certificate from issuer`, `tls: job failed`), and every TLS handshake of the site then fails (`tlsv1 alert internal error`, also for a client that ignores the certificate). A switch to ACME that cannot succeed is therefore **not a rejected load** — only the missing confirmation and the timer catch it. After the bad load the admin socket keeps answering (200); the revert — `/load` of the previous configuration over the Unix socket — answers 200 in 0.01 s and the site serves again at once. A Caddy restart while the bad configuration is loaded (file unchanged) starts the file: previous configuration active. A syntactically invalid configuration is rejected with 400 at once; the previous stays. Side finding: the throwaway Caddy could not bind `:80` (the platform's Caddy owns it, the spike process has no `CAP_NET_BIND_SERVICE`); the spike runs with `auto_https disable_redirects` and TLS-ALPN-01 only. |
| S-D4 | **0.014–0.015 s**, 368 lines / 56 KB of the last 24 h (the 500-line limit was not reached). `short-iso`: `<RFC 3339 offset> <host> <identifier>[<pid>]: <message>` with `SYSLOG_IDENTIFIER=aiployd`; aiployd's own lines carry Go's second timestamp (`2026/12/22 12:56:51 …`). The SEC-08 markers (`geheim-wert-123`, `operator-wert`) and `Authorization: Bearer`: **0 hits**. Other sources of §4.4 in 24 h: `caddy` 1905 lines, `aiploy-firewall` 27 lines — the caps (5000 lines, 2 MiB) keep every call small, a call costs about 15 ms. |

Consequences for the design (binding for the lanes): the guarded switch cannot
detect a failing ACME switch at load time; the confirmation must prove that the
browser came through the switched configuration (a marker the switched render
stamps and a Caddy restart loses); and every Caddy load must be serialized with
the switch state so that no stale render can undo a revert.

**Design review (oracle) of spec 07 §2, §4.1.2 and §7 before Pass 1.** In Phase C the
reviews of mTLS and of the override found their design defects before any code existed;
the login, the guarded switch and the in-process dispatch are the parts of this phase
with the same potential.

## 2. Decisions (details and limits in spec 07)

- **No commands on the operator's machine** (operator requirement of 2026-12-23,
  OPS-14). Apart from the host one-liner everything happens in the browser: the root is
  served as DER, the platform issues the browser certificate as a PKCS#12 download, the
  account is set up with the printed setup code. The CLI stays for agent machines and
  for emergencies.
- **API first.** Every capability is a REST endpoint first, with Go tests, before any
  page exists. The dashboard is a client: for the local host it dispatches in-process
  on the API multiplexer (marked in the request context), for attached hosts over
  HTTPS with the pinned root of that host. The dashboard acts through its own operator
  token `dashboard`; revoking that token stops every dashboard action.
- **One account, no open first run.** Username and password; the first setup and a
  password reset need a one-time setup code from the host (installer output or
  `aiployd operator setup-code`); non-interactive installations set the account with
  installer flags. argon2id, lockout, session cookie with `__Host-` prefix, CSRF token
  plus `Origin` check.
- **Live configuration.** Precedence `AIPLOY_*` environment variable > database >
  config file > default. The loops and every proxy render read one atomically swapped
  snapshot per pass instead of their copy from startup. This refactor is the condition
  for D2: without it the next route refresh would render a switched configuration back
  to the old one.
- **Guarded switch.** Load into Caddy without writing the file; confirmation only
  counts when the browser reaches the daemon under the new configuration; a timer in
  the daemon reverts at the deadline; a leftover pending switch is reverted at start;
  `exposure: public` needs an existing client certificate.
- **Production.** Operator only, hidden from agents. Source of truth are stable tags
  (`^v[0-9]+(\.[0-9]+)*$`); the operator promotes, the environment stays pinned until
  the next promote; the reconciler skips it; nothing rolls it back automatically; the
  monitor alarms; backups daily and before a promote; never cleaned up.
- **Attached hosts are independent installations.** One dashboard, several hosts; a
  dedicated operator token per attached host; settings of attached hosts read-only.
- **Surface.** Server-rendered HTML from Go with embedded assets and vanilla
  JavaScript; German surface; strict CSP without inline code; `ai-ploy`, `dashboard`
  and `console` become reserved project names; `dashboard_listen` is loopback only.
- **GitHub.** The App remains the only platform credential (`contents: read`,
  "All repositories"); the installation is resolved automatically for every new
  project (today only on `PUT /projects/{p}/github`); the registration from the
  dashboard is built only if S-D1 succeeds, the form for app id and key stays in any
  case.

**Design review (oracle) of §2, §4.1.2 and §7, 2026-12-22 — binding for the lanes.**
The review confirmed the direction and found five blockers before any code existed;
each is a rule below, the lane that implements it is in brackets.

- *Dashboard site and stamps.* The site `ai-ploy.<domain>` is rendered like the API
  site with `header_up` (overwrite) for `X-Real-IP {remote_host}`, both
  `X-Aiploy-Client-*` headers and the generation marker; a bare `reverse_proxy` would
  pass a browser-supplied `X-Real-IP` on (forged audit addresses, the per-IP limit of
  the login bypassed). `dashboard_listen` is validated as loopback-or-empty like
  `enroll_listen`. [G]
- *Proof of the confirmation.* The switched configuration stamps a random
  `generation` (`settings_pending.generation`, migration v8 amended before any
  database applied it) on **both** operator-facing sites — `ai-ploy.<domain>` and
  `api.<domain>`, so that a host with `dashboard_listen: ""` can confirm over the API
  and a Caddy restart (which loses the marker) can never count as a confirmation.
  The render without a pending switch deletes the header (`header_up
  -X-Aiploy-Proxy-Generation`). A confirm without the marker is `409`, loads the
  pending configuration again and asks to confirm again. [G]
- *One loader, one mutex.* Every Caddy load goes through one serialized path that
  covers snapshot → render → `/load` → persist; switch, confirm, revert and the timer
  take the same mutex. While a switch is pending no path writes the Caddyfile
  (`proxy.Reload` persists today after a 2xx load and when Caddy is down — a route
  refresh inside the window would put the switched configuration on disk). The
  pending overlay is published only after a successful load. [A sets the hook
  `reloadProxy`, G implements]
- *Pending values are a render-only overlay.* API handlers and loops keep reading the
  confirmed configuration until the confirmation (otherwise an environment created
  during a pending `public → lan` window would stay unprotected after the revert, or
  `auth()` would enforce an mTLS mode Caddy does not run). Only `proxy.Render` sees
  the overlay. `GET /settings` shows the persisted values plus `pending`. [G]
- *State machine.* The revert restores the previous **source**: `previous` is a JSON
  map key → `{value, had_row}`; rows the switch created are deleted, old rows
  restored. Confirm = load → persist → one transaction whose `DELETE FROM
  settings_pending WHERE id=1 AND generation=?` treats 0 rows as "the timer won".
  Preconditions run the whole `config.Validate()` on the resulting configuration and
  require an active client certificate whenever the result has `mtls_mode: required`
  or `exposure: public`. At start a leftover row is never adopted: audit
  `settings.reverted` (daemon restart), delete it, and let the first reload repair a
  Caddy that still runs the switched configuration. `VerifyMTLSRendered` checks the
  dashboard block as well. [G]
- *In-process dispatch.* The dispatcher copies the Caddy-stamped identity headers
  (`X-Aiploy-Client-*`, generation) into the inner request; `mtlsBindingOK` skips
  only the token-binding equality for dispatched requests (Caddy has no CRL — a
  revoked browser certificate must not keep the dashboard open). `Dispatch` enforces
  the `/v1/` prefix, the method set, a clean path and the 1 MiB body limit, and
  parses the content type with `mime.ParseMediaType`. [B, A; the one line in
  `mtlsBindingOK` is set by the orchestrator after lane A]
- *Account.* The setup code is consumed atomically (`UPDATE … WHERE used_at='' AND
  expires_at>now`, one row) before the account is touched; minting a code invalidates
  the earlier ones; a reset (and `aiployd operator set`) revokes every session **and**
  rotates the `dashboard` token (a leaked dashboard token must not survive a password
  reset); at most one active token named `dashboard`; a reset keeps the username.
  argon2id (64 MiB) sits behind a gate of two concurrent verifications, an unknown
  username runs a dummy verification with the same parameters; counters and the
  per-IP map are bounded; the per-IP check runs before the hash (HTTP layer, Pass 4).
  `last_seen_at` is written at most once a minute. A `401` of the inner `auth()` ends
  the session (token revoked), it is never shown as a session expiry. [B; Pass 4 H]
- *Pages.* The CSP gains `connect-src 'self'` (the pages poll JSON endpoints with
  `fetch()`); every dashboard response carries `Referrer-Policy: same-origin` (not
  no-referrer: the Fetch Standard makes form POSTs from such a page send `Origin: null`, which
  locked every real browser out of the login — operator report of 2026-12-23),
  `X-Content-Type-Options: nosniff` and `Cache-Control: no-store`. No GET changes
  state; the only exception is the GitHub return, which needs a session and a `state`
  bound to it. Two `__Host-` cookies (session and CSRF pre-session), rotated on
  login, setup and reset. [H]
- *Attached hosts.* For `mtls_mode: required` the attach enrolls a certificate for
  the pasted token, creates the dedicated token, mints an enrollment token **for the
  dedicated token** and enrolls a second certificate for it (the first is bound to
  the pasted token and would fail the binding); at most 32 hosts; the root
  fingerprint is compared over the DER certificate in constant time. [F]
- *Production and names.* A reserved project name gets no production environment
  (its URL would be the dashboard site); `Render` skips a route whose host is a
  platform host and logs it. [C, G]
- *Migrations.* v9 (`hosts`) is added together with v10 in Pass 2; a test pins
  `migrations[i].Version == i+1`. [orchestrator]

## 3. Passes and lanes

Shared files (`internal/store/migrations.go`, the route block of
`internal/api/api.go`, the kind checks of `internal/deploy/deploy.go`, the loop starts
in `cmd/aiployd/main.go`) get their hook points and their migrations from the
orchestrator before the lanes of a pass start, so that lanes never write the same file.
Each lane runs its own packages' tests; the orchestrator runs the full suite at the end
of the pass.

### Pass 1 — foundations: live configuration, settings, account (hermetic)

| Lane | Scope (write) | Content | Acceptance |
|---|---|---|---|
| A | `internal/config/**`, `internal/settings/**` (new), `internal/store/settings.go` (new), `internal/api/settings.go` (new), read sites in `internal/deploy/{monitor,quota,egress,ports,reconcile,backup,gitauth}.go`, settings reads in `internal/api/{api,mtls}.go`, startup in `cmd/aiployd/main.go` | Migration v8; precedence; runtime settings; the loops read the snapshot; effective configuration before the first proxy reload | Precedence matrix (environment > database > file > default); every runtime key takes effect in the next pass (fake clock); an invalid value changes nothing; startup with a setting in the database renders from it |
| B | `internal/dashboard/{account,sessions}.go` (new), `internal/store/dashboard.go` (new), `cmd/aiployd/operator.go` (new), one hook in `auth()` of `internal/api/api.go` | Migration v7; argon2id; setup codes; sessions; `aiployd operator …`; the context marker that skips the token rate limit | Hash round trip; code single use and expiry; idle and absolute timeout; revoke all; the marker cannot be set over HTTP |

Live check: upgrade on test-03, `test/e2e/full-function.sh` 88/88 (the refactor touches
every loop), `aiployd operator setup-code` prints a code, `GET /v1/settings` shows the
sources, a changed monitor interval is visible in the journal.

### Pass 2 — production, logs, metrics (hermetic, parallel)

| Lane | Scope (write) | Content | Acceptance |
|---|---|---|---|
| C | `internal/api/production.go` (new), `internal/store/releases.go` (new), kind checks in `internal/deploy/{reconcile,deploy,backup,cleanup,monitor}.go` | Kind `production`; rights; releases; promote; rollback; backups; exclusions from reconciler, TTL, auto-rollback | Agent `403` on every production route and omitted from lists; promote pins to the tag; no reconciler deployment; no automatic rollback from the pipeline, the monitor or a cancel; backups for production; stable tag rule |
| D | `internal/api/logs.go` (new), `internal/deploy/logs.go` (new: journal reader), `internal/api/audit.go` (new: the audit list moves here and gains filters), `internal/store/audit.go` (new), extension of `getLogs` | Environment logs; platform logs; downloads; audit filters and export | Masking with a marker as in SEC-08; line and size caps; `journalctl` arguments cannot be influenced beyond the validated values; CSV; `/audit` without parameters unchanged |
| E | `internal/metrics/**` (new), `internal/store/metrics.go` (new), `internal/api/metrics.go` (new), loop start hook in `cmd/aiployd/main.go` | Migration v10; collector; roll-up and retention; series; deployment statistics; export | Parser against the fixture of S-D2; assignment over the compose label including branch and slot projects; roll-up arithmetic; retention; export formats; range limits |

### Pass 3 — attached hosts and the guarded switch (hermetic, then live)

| Lane | Scope (write) | Content | Acceptance |
|---|---|---|---|
| F | `internal/client/**` (new: moved from `cmd/aiploy`), `cmd/aiploy/**` (uses the package), `internal/hosts/**` (new), `internal/store/hosts.go` (new), `internal/api/hosts.go` (new) | Migration v9; client with pinned root, enrollment and renewal; attach; check loop; detach; path allowlist | Pinning against a test server with a generated root (wrong fingerprint refused); attach state machine including the branch `mtls_mode: required`; allowlist rejects foreign paths; the tests of `cmd/aiploy` stay green unchanged |
| G | `internal/proxy/**` (load without persist, site `ai-ploy.<domain>`, start-up verification), `internal/settings/**` (pending), `internal/api/settings.go`, `cmd/aiployd/main.go` (revert at start, dashboard listener) | Guarded switch; preconditions; render of the dashboard site; reserved names | State machine: confirm, revert, timeout, leftover at start; preconditions; render with and without `client_auth`; `VerifyMTLSRendered` for the dashboard site. Live drill of OPS-11 on test-03 |
| H0 | `internal/api/github.go`, `internal/github/manifest.go` (new) — **only if S-D1 succeeds** | Manifest; registration; `state` | `state` single use and bound to the session; exchange against a mock as in the C6 tests |
| H1 | `internal/api/github.go`, `internal/api/api.go` (hooks after the project creation and in the repository verification), `internal/deploy/gitauth.go` (resolution when a fetch finds no installation) | Automatic resolution of the installation for new projects (§4.8), independent of S-D1 | A new project with a github.com URL carries its installation without any further call; other URLs and a failing resolution leave the project on the deploy key; audit `github_installation.auto` |

Live check: host one-liner on test-04 (`--domain test-04.lan --dns external`; entries
in `/etc/hosts` on test-03 for `api.test-04.lan`, `ca.test-04.lan` and
`enroll.test-04.lan`), then the attach of test-04 over the API (`POST /v1/hosts`, check
loop, detach with revocation on the host); the switch drill of S-D3/OPS-11. The agent
client on test-04 keeps pointing to test-03.

### Pass 4 — the surface (hermetic with `httptest`, then live)

| Lane | Scope (write) | Content | Acceptance |
|---|---|---|---|
| H | `internal/dashboard/**` (pages, templates, assets, host clients) | Every page of §3: login and setup, hosts, projects, environments, production, tokens and mTLS, GitHub App, settings with the pending view, logs, audit, metrics, account | Every page renders for an empty and for a full store; CSRF and foreign `Origin` rejected; the CSP header is exact; marker test: no secret value in any response; the in-process dispatch carries the browser's address. Live: OPS-09 |

### Pass 5 — installer, documentation, live verification, release preparation

| Lane | Scope (write) | Content | Acceptance |
|---|---|---|---|
| I | `install/install-host.sh`, `test/e2e/dashboard.sh` (new), `test/e2e/production.sh` (new) | Flags `--operator-user`, `--operator-password-file`, `--dashboard-reset`; setup code and host line in the output; `dashboard_listen` carried over; the two suites with cookie handling | `bash -n` clean; fresh installation and re-run on test-03: code printed once, account set without interaction, reset works |
| J | `docs/spec/{02,03,05,06}-*.md`, `docs/runbook.md`, `README.md`, `docs/plan/verifikation.md`, `docs/plan/fehlende-features.md`, `docs/intent/ai-ploy.md`, `install/skills/aiploy/SKILL.md`, `install/orchestrator-append.md`, `install/agents-snippet.md` | Contracts (production in the API and data model, installer flags, T12 "Dashboard" in the threat model); runbook: first login, password reset, attaching hosts, public operation with browser certificate, guarded switch, production; verification rows; agent context: production is operator only | Every path named in the docs exists; the briefing of the agents answers the production rules |
| live (orchestrator) | test-03 (dashboard and first host), test-04 (agent machine and attached host) | `test/e2e/full-function.sh` 88/88; both new suites; attach of test-04; production round trip (tag → promote → rollback); switch drill | Evidence per id in `docs/plan/verifikation.md` |

## 4. Verification ids

Results go to `docs/plan/verifikation.md` as the ids are verified.

| ID | Claim |
|---|---|
| FEAS-11 | The GitHub App can be registered from the dashboard over GitHub's manifest flow — or, if S-D1 fails, the form for app id and key works end to end |
| SEC-17 | The dashboard cannot be used without the password: setup only with a one-time code; CSRF and a foreign `Origin` are rejected; no inline code under the CSP; no secret value in any page or export; the in-process dispatch cannot be triggered over HTTP |
| SEC-18 | Agents have no access to production (every route `403`, omitted from lists) and cannot trigger a deployment there |
| OPS-09 | First login, lockout, session timeouts and password reset behave as specified |
| OPS-10 | Production: promote by stable tag pins the environment; rollback goes to a previous production state; nothing happens without the operator; backups run daily and before a promote |
| OPS-11 | Runtime settings take effect without restart; an unconfirmed guarded switch reverts by itself; a confirmed switch survives a restart |
| OPS-12 | Metrics and logs: samples, roll-up, retention and exports are correct; logs are masked and capped |
| OPS-13 | An attached host is shown and operated from the same dashboard; an unreachable host is only marked; detaching revokes the token on the host |
| OPS-14 | Browser setup without commands: the platform root is served as DER and the browser certificate is issued by the platform as PKCS#12 (first device over `https://enroll.<domain>/` with a one-time token the installer prints, further devices on the dashboard page) — added on the operator requirement of 2026-12-23 |

## 5. External steps (operator)

1. GitHub. On test-03 the organization App **`ai-dok-test`** is registered since
   2026-12-22 (app id 6343165, installed on "All repositories", installation
   196043408; it replaced `ai-ploy-test`). Nothing is left to do there for the test
   platform. Open: the browser login of the operator for the spike S-D1, and the same
   three steps (create App, generate the key, register on the platform) on every further
   hosting host until the registration from the dashboard (D7) exists. The token in
   `.secrets/testserver.md` is not needed for the dashboard and is to be revoked when
   the work is done.
2. Nothing for the hosts: the two existing test servers are used, test-04 takes the
   second hosting installation.
3. For public operation later: a real domain, ports 80 and 443 reachable from the
   internet, and a client certificate for the browser (PKCS#12).
4. The decision on the release; nothing is published without a go-ahead.

## 6. Effort and order

Rough magnitude in AI working days including review: spikes and design review 0.5 ·
Pass 1 2–3 · Pass 2 3–4 · Pass 3 2–3 · Pass 4 3–4 · Pass 5 1–2 — about **12–16 days**.

Why this order:

- The API comes first: it is testable without a browser and later serves CLI and MCP
  tools with the same guarantees.
- The live configuration (Pass 1) comes before any switch (Pass 3), because every
  render must read the effective configuration.
- The surface (Pass 4) comes last: it is the largest part and depends on all endpoints.
  After Pass 3 the capabilities exist over the API; after Pass 4 the dashboard is
  complete for the local host.
- Production and the guarded switch are usable through the API before the surface
  exists, so a review can check them independently of the pages.

## 7. Risks and known limitations (planned)

- **The live configuration touches about fifteen read sites** in the deploy package
  (monitor, quotas, egress, reconciler, port refresh, backups, git authentication). A
  wrong site shows as a loop that ignores a setting; the full-function suite runs after
  Pass 1 and after Pass 3.
- **The GitHub manifest flow may not accept a return to a LAN host** (S-D1). The form
  for app id and key covers the goal in that case.
- **ACME and public operation stay untested** until there is a real domain. The drill
  uses a switch that must fail; the revert is the tested part.
- **The revert timer needs the Caddy admin socket on loopback.** The Caddyfile is only
  written on confirmation, so a Caddy restart during a pending switch returns to the
  previous configuration on its own.
- **An upgrade adds a LAN site to every installation** (`ai-ploy.<domain>`). It is
  protected by the setup code from the first second; an operator who does not use the
  dashboard switches it off with `dashboard_listen: ""`.
- **The primary host holds operator tokens of every attached host** (shown on the
  attach page); with production on an attached host this weakens the separation that
  A1 originally wanted.
- **The browser certificate is issued by the platform** (PKCS#12 download, one year,
  revocable) since the operator requirement of 2026-12-23; the import itself is a
  click in the browser or key store. On iPhone/iPad only Safari presents it — Chrome and
  Brave for iOS answer `ERR_SSL_CLIENT_CERT_AUTH_NEEDED`.
- `GET /v1/overview` answers `null` for an empty store today; the pages handle it, and
  lane H may return `[]` instead.
- **Residual (final gate):** the generation marker of a pending switch can be forged by a
  local process that holds an operator token and talks to the loopback listener — such a
  process can start a switch anyway; through Caddy the marker is always overwritten.
  The installer's host line carries the bootstrap operator token; after attaching, the page
  asks to revoke it, which also disables the installer's account detection (mint a code by
  hand then). One-time values are shown once per session and redirect target path (a second
  tab on the same path would be that one display).
- **test-04 is agent machine and attached hosting host at the same time during the
  tests.** The host one-liner installs Docker, Caddy and the firewall rules there; the
  agent client keeps its own configuration and certificate for test-03. 4 GiB RAM are
  enough for the attach test with one or two small stacks.

## 8. What must be decided before Pass 1

- Second hosting host: **decided on 22.12.2026** — the two existing test servers;
  test-04 takes the second hosting installation (`test-04.lan`).
- GitHub: **done on 22.12.2026** for test-03 — organization `ai-dok-test`; App
  created, installed on "All repositories", registered (§5). Open: the browser login
  of the operator for the spike S-D1.
- The surface language is German (fixed in the spec, reversible in the templates).
- Whether test-03 gets its dashboard account during the Pass 1 live check (suggested:
  yes, with the setup code printed in that session only).

## 9. What this changes in the existing documents

- `docs/intent/ai-ploy.md`: "humans do not click" gets the exception operator in the
  dashboard; production is planned for the same instance (done on 2026-12-22).
- `docs/plan/fehlende-features.md`: A1 and A2 reactivated in changed form; Phase D
  reduced to the optional items (done on 2026-12-22).
- `docs/spec/02-agenten-api.md`: pointer to this specification (done on 2026-12-22);
  the endpoints themselves follow in Pass 5 with the implementation.
- `docs/spec/03`, `05`, `06`, the runbook, the README, the agent skill and the
  verification matrix: in Pass 5, lane J.
