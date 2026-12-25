# Runbook — ai-ploy Operations

For the operator. All commands on the hosting host as root, except
where noted otherwise.

## Installation and Upgrade

```bash
# Initial installation (fresh Debian 13 / Ubuntu 24.04 machine)
curl -fsSL <release-url>/install-host.sh | bash -s -- --domain example.com --dns external
# or with local binary (test/development):
AIPLOY_BINARY=/path/aiployd bash install/install-host.sh --domain example.com --dns external

# Upgrade: run installer again with new release.
# It is idempotent: DB, master key, tokens and CA remain,
# aiployd is restarted, migrations run automatically.
curl -fsSL <release-url>/install-host.sh | bash -s -- --domain example.com --release <release-url>
```

The installer verifies every release asset against the signed `SHA256SUMS`
manifest before installing anything (see "Signed Releases" below). Check the
installer script itself with Minisign before `curl | bash`; `--verify-only`
previews the verification without changing anything.

### Schema Migrations

`aiployd` records the applied schema version in the table `schema_migrations`
(`version`, `applied_at`) of the state database. At every start the binary compares
that version with the migrations compiled into it; if the database is up to date,
nothing is written. A database from before the migration framework is stamped as
version 1 (baseline) at the first start.

- Before a pending migration is applied, a consistent snapshot of the database is
  written next to it as `/var/lib/aiploy/aiploy.db.bak-<version>` (e.g.
  `aiploy.db.bak-1`). The number is the schema version the backup still contains,
  i.e. the state before the change. A fresh database is created without a backup.
- If the database reports a higher version than the binary knows, the start is
  aborted with `database schema version N is newer than this binary supports
  (version M): binary too old` — nothing is written and no backup is made. Install
  a newer `aiployd`.
- If a migration fails, its transaction is rolled back completely (including the
  version row); the version stays unchanged and the backup remains.
- Rollback to the previous binary: `systemctl stop aiployd`, copy
  `aiploy.db.bak-<version>` over `aiploy.db`, remove `aiploy.db-wal` and
  `aiploy.db-shm`, then start the old binary.
- **Cross-version rollback (drilled on test-03, 2026-12-21):** a state backup
  taken before the migration holds the previous schema, the previous
  `config.yaml` and the previous PKI; a rollback is the restoration
  procedure below with that backup plus the old binary. Restore the
  database **before** the old binary starts (it refuses a newer schema).
  Switching back to an offline CA afterwards is the installer run with the
  `--ca-*` trio and `--mtls` (the CA handover runs after aiployd's first
  reload).

Agent machine:

```bash
curl -fsSL <release-url>/install-agent.sh | bash -s -- \
  --api https://api.example.com \
  --ca-fingerprint sha256:<from-host-installer> \
  --token-file /path/agent-token
```

### Dashboard Account and Installer Flags

The dashboard is served at `https://ai-ploy.<domain>` and is switched on by
default (`dashboard_listen: 127.0.0.1:8082`; empty switches it off). Until a
dashboard account exists, the installer prints a one-time **setup code** on
every run (valid 24 h, shown once, stored hashed) — that code is the first
login. The account flags are optional:

```bash
# non-interactive: create or update the account (revokes all sessions)
bash install-host.sh --domain example.com \
  --operator-user ops --operator-password-file /root/dashboard.pw   # mode 0600 or stricter
# forgotten password: revoke all sessions, print a fresh setup code
bash install-host.sh --domain example.com --dashboard-reset
```

- The installer learns whether an account exists from `GET /v1/health`
  (`dashboard.account`) using the bootstrap operator token. When the bootstrap
  tokens were rotated, it mints no code blindly and prints a hint instead —
  mint a code by hand: `aiployd operator setup-code`.
- `aiployd operator set --user NAME --password-file FILE` (mode 0600 or
  stricter) updates the account without a code and revokes every session; a
  reset keeps the username and rotates the `dashboard` token.
- After a re-run the installer prints the settings the database overrides,
  read-only (`aiployd settings show`).

### The self-test and the options of the installers

At the end of the host installation the installer runs `aiploy selfcheck`: it checks
the API, the identity, the health and the API over HTTPS against its own CA. The
deployment part of the self-test needs a repository — the platform ships none:

```bash
# the repository of the test project (a path or an URL)
bash install-host.sh --domain example.com --selfcheck-repo /srv/aiploy-test/shop
# or in the client configuration: "selfcheck_repo": "/srv/aiploy-test/shop"
```

Without a repository the self-test runs without the deployment part and says so; the
installation does not fail because of it. `aiploy selfcheck` can also be run by hand at
any time (the same configuration, the same output).

The options of the host installer that change the run (the complete list is in
`--help`):

| Option | Effect |
|---|---|
| `--force` | allows a re-run that changes the domain or the modes (without it the run aborts and names the difference) |
| `--upgrade` | an explicit upgrade run (back up the database, install the new binary, run the migrations, restart the service) |
| `--unattended` | no interaction; the automatic security updates and the basic firewall rules for the LAN |
| `--dns-upstream ADDR` | the resolver the containers get (a literal IPv4 or IPv6 address; the same key as `--dns-addr`) |
| `--backup-repo REPO`, `--backup-passphrase-file FILE` | the off-host backup target and the file with the passphrase |
| `--selfcheck-repo URL` | the repository of the self-test (see above) |

The agent installer knows `--dry-run` (print what would be done, change nothing),
`--uninstall` (remove what the installer created), `--omos-config PATH` (place a
ready-made OMOS configuration instead of installing OMOS), `--opencode-version VER`
and the aliases `--no-omos` and `--no-trust`.

**If the installation aborts with the firewall:** the rules of
`/etc/aiploy/firewall.sh` could not be applied and the container network would stay
unprotected — the installation stops on purpose. The journal names the cause
(`journalctl -u aiploy-firewall`). A warning about the resolver
(`AIPLOY_DNS_ADDR='…' is not an IPv4 literal - the DNS exception is skipped`) is not
fatal: the protection rules are applied anyway, the containers then resolve over their
own path.

### Provider Auth on the Agent Machine

Agent runs need a provider credential. The installer stores it in OpenCode's own
credential store with `opencode auth import` (non-interactive); `opencode auth login`
is interactive and is not used.

```bash
# on the agent machine: credential file in the format of `opencode auth export`
cat > auth.json <<'JSON'
[{"id":"cred_aiploy_opencode","integrationID":"opencode","label":"aiploy","active":true,"value":{"type":"key","key":"<API-KEY>"}}]
JSON
chmod 600 auth.json
bash install-agent.sh --api https://api.example.com --ca-fingerprint sha256:<hex> \
  --token-file /path/agent-token --provider-auth auth.json
shred -u auth.json
opencode auth list        # shows "OpenCode  aiploy  stored", also in a new shell
```

- The file must be mode 600 or stricter; the installer refuses group/other access and
  never prints the key or puts it into an argument.
- The import is idempotent: the same `id` is skipped on a second run. To rotate a key,
  remove the stored account first (`opencode auth logout opencode aiploy`) or use a new
  `id`, then import again.
- A saved account takes precedence over an environment variable of the same provider;
  `OPENCODE_API_KEY` in the shell is no longer needed.
- Storage: OpenCode's SQLite database (`opencode debug paths db`) of the user who ran
  the installer. It is not part of the aiploy state backup.
- `--provider-auth -` reads the JSON from stdin; that only works when the installer
  runs from a file, not via `curl | bash`.

## Signed Releases (Minisign)

Since C2, a release is only installed when a Minisign signature over the checksum
manifest verifies against a pinned public key, the manifest version matches the
requested tag and every downloaded file is listed in the manifest and matches its
checksum. `scripts/build-release.sh <version>` writes `SHA256SUMS` over **all**
assets of `dist-release/` (except the manifest itself and `SHA256SUMS.minisig`)
with the first line `# aiploy-release: <version>`; `scripts/sign-release.sh`
signs the manifest and both installers (`*.minisig` next to each). The per-binary
`.sha256` files remain for legacy releases; they are ordinary manifest-covered
assets in a signed release.

### Key generation and where the private key lives

```bash
# on the operator's machine (offline is fine):
minisign -G -p aiploy-release.pub -s aiploy-release.key
# unencrypted copy for CI (minisign cannot read a password non-interactively):
minisign -C -W -s aiploy-release.key
```

- The private key stays offline on the operator's machine. For CI signing, store
  the **unencrypted** key as the repository secret `MINISIGN_SECRET_KEY` (path or
  key content are both accepted by `scripts/sign-release.sh`; the key is never
  passed as an argument and temp copies are removed on exit).
- Publish the public key with the release notes. The raw public-key line goes
  into `install/release-keys.pub` **and** into the `AIPLOY_MINISIGN_PUBKEYS`
  constants of both installers — the two places must match; `scripts/check-release-keys.sh`
  (run in CI and in `build-release.sh`) fails when they diverge.
- Until a key is pinned there, the installers refuse every signed release and the
  release workflow refuses to publish: fail-closed by design.
- Stronger option: sign outside CI (build locally, `scripts/sign-release.sh`,
  `gh release upload`). CI then only publishes what you handed it; the `MINISIGN_SECRET_KEY`
  secret never exists in the repository.

### Key rotation

The installers pin a **list** of public keys; any one match is enough.

1. Generate a new pair, publish the new public key, append its raw line to
   `install/release-keys.pub` and to both installer constants (same commit),
   sign new releases with the new key.
2. Old installers keep the old list and still verify old releases; new installers
   accept both keys, so upgrades from any previous release work.
3. After the transition window, remove the old key line from the file and both
   constants in the same commit (installers that only know the old key keep
   working against already-installed releases; new installs need the new installer).

### Fetch and verify the installer

In pipe mode (`curl … | bash`) the installer cannot verify itself — the recipe
is fetch, verify, then run:

```bash
REL=https://github.com/<org>/ai-ploy/releases/download/vX.Y.Z
curl -fsSLO "$REL/install-host.sh" && curl -fsSLO "$REL/install-host.sh.minisig"
minisign -Vm install-host.sh -x install-host.sh.minisig -P <release-public-key>
bash install-host.sh --domain … --release "$REL"
```

`--binary PATH` installs the local binary unverified (it never passes through
the release channel); side assets fetched from `--release` are still verified
against the signed manifest.

### What the signature protects — and what it does not

- Protects against: tampering in transport (CDN/proxy/MITM), tampered or swapped
  uploads, wrong-version manifests, and assets that are not covered by the signed
  manifest (unlisted assets are refused).
- Does **not** protect against: a compromised repository, workflow or operator
  machine — the signing key lives there, so an attacker with that access can sign
  their own release. Signing outside CI reduces the workflow exposure but not the
  repository exposure.
- `--allow-unsigned` (only together with `--release-version <tag>`) reinstates the
  legacy per-file `.sha256` path for old releases. The sums come from the same
  untrusted channel as the files themselves — the installers print exactly that
  warning.
- `--verify-only` downloads and verifies everything an installation would use and
  changes nothing (exit 0/1). The drill `test/release-verify-drill.sh` exercises
  all refusal paths hermetically (SEC-13).

## Daily Operations

| Task | Command / Path |
|---|---|
| Dashboard | `https://ai-ploy.<domain>` (login with the setup code, see "Dashboard (phase D)") |
| Agent-Cockpit (optional) | `https://ai-ploy.<domain>/agent/` (embedded in the dashboard, see "Agent-UI") |
| Platform status | `aiploy doctor` (client) or `GET /v1/health` |
| Overview of all projects | `GET /v1/overview` (operator) |
| Who did what? | `GET /v1/audit` (operator), retained for 180 days; filters and CSV/JSON export since Phase D |
| Is a deployment stuck? | `journalctl -u aiployd -f`, build logs under `/deployments/{id}/logs?stream=build` |
| Stop deployments | Destroy environment: `DELETE /v1/projects/{p}/environments/{env}` |

Already running automatically: reconciler (120 s), TTL cleanup (dev 7 d, preview 14 d
inactivity; daily), Docker prune, daily beta backups.

Port refresh (at every start and every 60 s, `AIPLOY_PORT_REFRESH_INTERVAL_SEC`):
aiployd compares the stored port of every ready or failed environment with the port
Docker currently publishes and corrects database and Caddy routes when they differ.
Docker assigns a new host port on every container start, so after a host reboot or a
single container restart the stored port is stale without this refresh.

## Branch Environments (dev per branch)

A project can have several dev environments at the same time, one per branch.
Every branch environment has its own URL, its own stack and its own
deployments.

```bash
# Create the environment of a branch (the API and the CLI)
curl -X POST -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"branch":"feature/x"}' https://api.<domain>/v1/projects/shop/environments/dev
aiploy env create shop dev feature/x

# Inspect: the branch, the slug and the URL are in the status
curl -H "Authorization: Bearer $TOKEN" https://api.<domain>/v1/projects/shop/environments/dev-feature-x
aiploy env status shop dev-feature-x

# Deploy (without a ref the branch of the environment is deployed)
aiploy env deploy shop dev-feature-x
aiploy env deploy shop dev-feature-x feature/x

# Destroy
aiploy env destroy shop dev-feature-x
```

| Task | Command / Path |
|---|---|
| URL of a branch environment | `https://<project>.dev-<slug>.<domain>` (the slug is the branch in lower case: `feature/x` → `feature-x`) |
| Work directory | `/var/lib/aiploy/work/<project>/dev/<slug>` |
| Compose project | `aiploy-<project>-dev-br-<slug>` (the blue-green slot: `…-br-<slug>-a`) |
| Containers | `docker ps -q --filter label=aiploy.project=<project> --filter label=aiploy.env=dev --filter label=aiploy.branch=<slug>` |
| All environments of a project | `GET /v1/projects/{p}` → `environments` |

Rules:

- The branch is part of the identity of the environment: the deployments, the
  rollback, the cancel and the supersede stay inside the branch.
- A branch environment is destroyed automatically after 7 days without
  activity (the TTL of dev). The cleanup evaluates every environment on its
  own: an expired branch environment goes away, the fresh ones stay.
- The slug must be unique in the project: two branches with the same slug
  are refused with `409 branch_conflict`.

## Blue-Green Deployments

A deployment of a stack whose web service is eligible runs blue-green: the new
version starts in the slot that does not serve the traffic yet, it is checked,
the route is switched and the old slot goes away. The URL stays reachable
during the whole deployment.

| Task | Command / Path |
|---|---|
| Which slot serves an environment | `GET /v1/projects/{p}/environments/{env}` → `slot` (`a`, `b` or absent) |
| Switch duration | `journalctl -u aiployd \| grep "switched"` — the log line carries the duration of the switch and of the Caddy reload |
| Containers of a slot | `docker ps -q --filter label=aiploy.project={p} --filter label=aiploy.env={env} --filter label=aiploy.slot={slot}` |
| Compose project of a slot | `aiploy-{project}-{env}-{slot}` (the base stack is `aiploy-{project}-{env}`) |

Settings:

- `AIPLOY_BLUE_GREEN=false` turns the blue-green deployment off; the
  deployment then replaces the containers in place, like before. Use it when
  a stack does not work with two slots.
- `AIPLOY_BG_DRAIN_SEC` (default 3) is the time the old slot serves the
  requests that were proxied to it before the switch. `0` switches it off.

A stack is eligible when the web service mounts no volume, uses only the
default network, runs with one replica and no other service depends on it.
The reason of the decision is in the log (`deployment in place (...)`).

**Failure of a blue-green deployment.** The old slot keeps serving, the route
is not touched and the new slot is removed. The environment stays `ready` with
the error of the deployment (`last_error_code`). A failed switch
(`proxy_switch_failed`) keeps both slots running and the route points to the
old slot.

**Other services.** Only the web service runs in a slot. The other services
stay in the base stack and keep their containers, as long as their
configuration does not change. A service with a `build:` section is recreated
with every deployment — that is the known exception of the plan.

## Runtime Monitoring

aiployd probes the running application of every `ready` environment
(`monitor_interval_sec`, default 30 s). The probe is the same as the health
check of a deployment: HTTP against the published port with the host header of
the environment, the path from `health.path` of `aiploy.yaml`; a status below
400 counts as healthy.

A failed probe is counted per environment. When the number of consecutive
failures reaches the threshold (`monitor_fail_threshold`, default 3), the
alarm is raised:

- an audit entry `monitor.degraded` (status 503) with the resource
  `<project>/<environment>`;
- `last_error_code = runtime_unhealthy` and a short `last_error_message` on
  the environment (the state stays `ready`);
- a POST to `monitor_webhook_url` with
  `{"event":"env.degraded","project":…,"env":…,"url":…,"failures":N,"error":"…","ts":"…"}`.
  A failing webhook is logged and never stops the monitoring.

A healthy probe resets the counter.

**Automatic rollback.** In `preview` and `beta` the alarm also starts a
rollback to the last good deployment (`source=rollback`, `triggered_by=monitor`,
audit entry `monitor.rollback`, status 202) — but only if the automatic
rollback is enabled **and** a last good deployment exists whose id differs
from the current deployment of the environment. Otherwise only the alarm is
raised: `dev` is never rolled back automatically (the agent decides), and a
rollback to the current deployment would only restart the same broken state.
The rollback pins the environment to the last good state (as a manual
rollback does), so the reconciler does not immediately redeploy the desired
state over it; the pin is lifted when the desired state changes.

Disable the automatic rollback (the alarm stays):

```yaml
# /etc/aiploy/config.yaml
monitor_auto_rollback: false
```

```bash
# or in the environment of the service
AIPLOY_MONITOR_AUTO_ROLLBACK=false
```

| Setting | YAML key | Environment variable | Default |
|---|---|---|---|
| Interval of the probes | `monitor_interval_sec` | `AIPLOY_MONITOR_INTERVAL_SEC` | 30 s (values below 5 s fall back to 30 s) |
| Consecutive failures that raise the alarm | `monitor_fail_threshold` | `AIPLOY_MONITOR_FAIL_THRESHOLD` | 3 (values below 1 fall back to 3) |
| Automatic rollback in preview/beta | `monitor_auto_rollback` | `AIPLOY_MONITOR_AUTO_ROLLBACK` | true |
| Webhook for the degradation events | `monitor_webhook_url` | `AIPLOY_MONITOR_WEBHOOK_URL` | none (no notification) |

The environment variable wins over the configuration file. A value outside of
the valid range falls back to the default.

## Dashboard (phase D)

The operator panel under `https://ai-ploy.<domain>` (loopback listener
`dashboard_listen`, default `127.0.0.1:8082`, empty = off). One account;
every action runs over the REST API under the dedicated operator token
`dashboard` — revoking that token stops every dashboard action until a new
setup with a setup code. Agents never use the dashboard and have no access to
production anywhere (`403`, invisible in every list).

### First login and password reset

```bash
# on the host: print a one-time setup code (invalidates earlier codes)
aiployd operator setup-code
# set or update the account without a code (password file 0600, revokes all sessions)
aiployd operator set --user ops --password-file /root/dashboard.pw
# end every session
aiployd operator revoke-sessions
```

Open `https://ai-ploy.<domain>` → `/setup` (code, username, password) or
`/login`. A reset (code + new password on `/setup`) keeps the username and
revokes every session. Lockout: 5 failed logins in 15 minutes lock the account
for 15 minutes; sessions last 12 h absolute / 60 min idle.

### Settings and precedence

`GET /v1/settings` (operator) shows every setting with its source;
precedence `AIPLOY_*` environment variable > database > config file > default.
`PUT /v1/settings` changes the runtime settings (effective in the next loop
pass, no restart); guarded and start-up settings answer `403 setting_readonly`,
an environment override answers `409 setting_overridden`, an invalid value
`400 invalid_setting`. Values that can embed credentials are shown redacted
(`monitor_webhook_url` as `***`, URL passwords as `***`); submitting the shown
value keeps the stored one, a changed URL gets the stored password spliced in.
`aiployd settings show` is the read-only CLI view.

### The guarded switch (TLS, exposure, mTLS)

`PUT /v1/settings/proxy` (`{"settings": {…}, "confirm_seconds": 180}`, 30–600 s)
changes `tls_mode`, `exposure`, `acme_email`, `mtls_mode`, `mtls_enroll_cidrs`
for **every** site. It loads the switched configuration into Caddy without
writing the file; `GET /v1/settings/pending` shows the state. The
confirmation counts only when the browser comes through the switched
configuration (Caddy stamps a random generation marker on both operator
sites); a Caddy restart in between loses the marker — the confirm answers
`409`, the page reloads the pending configuration and you confirm again.
Without a confirmation the daemon reverts at the deadline (audit
`settings.reverted`); a leftover pending switch is reverted at daemon start.
Preconditions are checked on the resulting combination (`400
invalid_setting`; `exposure: public` additionally needs an active client
certificate, `409 client_certificate_missing`). Drill: `test/e2e/guarded-switch.sh` (OPS-11, 38/38 live on test-03).

### Production

Production is the fourth environment (`https://<project>.<domain>`), created
by the operator only. Source of truth are **stable tags** (`^v[0-9]+(\.[0-9]+)*$`):
`POST /v1/projects/{p}/environments/production/promote {"tag": "v1.2.3"}` rolls a
tag out (backup first when named volumes exist and `backup` is not `false`; a
failed backup refuses the promote). Promoting the same tag again is idempotent
(200). `POST …/rollback {"to": "previous" | "<sha>"}` goes only to states that
succeeded in production and pins the environment until the next promote.
Nothing is automatic: no reconciler, no TTL, the monitor alarms
(`monitor.degraded`) but never rolls back, a cancel never rolls back.
`POST …/deployments` and `…/reconcile` answer `409 ref_not_allowed` for
everyone. Backups run daily and before every promote (`GET/POST
…/production/backups`, restore operator only). `access_mode: public` exists
only for production on a public instance.

| Task | Command / Path |
|---|---|
| Stable tags of a project | `GET /v1/projects/{p}/releases` |
| Roll out / roll back | `POST /v1/projects/{p}/environments/production/promote` / `/rollback` (operator) |
| Production backups | `GET/POST /v1/projects/{p}/environments/production/backups`, restore via `/backups/{id}/restore` |

**Requirement: run production blue-green.** A failed promote on the in-place
path (a stack that is not blue-green eligible, or `AIPLOY_BLUE_GREEN=false`)
leaves the half-started new stack running — the automatic rollback of the
platform does not apply to production. Only the blue-green path keeps the
previous release serving when a promote fails. A reserved project name gets
no production environment (its URL would collide with a platform host).

### Attached hosts

Every further host is a complete, independent installation (own one-liner,
CA, database, domain). The installer prints a **host line** — it contains the
operator token of that host and goes only into the operator's terminal:

```
aiploy-host: domain=<domain> api=https://api.<domain> fingerprint=sha256:<hex> operator=<operator token>
```

Attach it in the dashboard (or `POST /v1/hosts` with the line as body): the
dashboard fetches the root over `http://ca.<domain>/root.crt`, compares the
fingerprint, verifies the pasted operator token via `GET /whoami` and — on
hosts with `mtls_mode: required` — needs an `enroll_token` minted **there for
the pasted operator token**; the dashboard then enrolls a second certificate
for its dedicated token `dashboard@<domain of this host>`. The pasted token is
not stored — revoke it on the host afterwards. At most 32 hosts; the health
check runs every 60 s and only marks a host; `DELETE /v1/hosts/{id}` detaches
and revokes the dedicated token remotely (best effort). Settings of attached
hosts are read-only in the dashboard; GitHub registration and the operator
account exist only on the local host.

### Runtime settings belong in the database

Since Phase D the runtime settings (monitoring, volumes, egress, GitHub URL,
`allow_local_repos`, intervals, backup) live in the database: dashboard
„Einstellungen" or `PUT /v1/settings`; precedence `AIPLOY_*` > database > file >
default. The installer writes only the config file and never touches the
database — a value set over the API survives every re-run. A value set by hand in
the file can be lost on a re-run (the installer preserves `allow_local_repos:
true` and the keys it knows; other manual keys are not preserved, spec 05).

### Trusting the platform root in a browser or on a device

After the host one-liner everything happens in the browser; the installer
prints the steps under **„Browser-Einrichtung (ohne Kommandos)"**. The root
lives at `http://ca.<domain>/root.crt` (PEM — the agent installer, the attach
flow and the aiploy client read this form). Browsers and the system key
stores of iOS, iPadOS, Android and Windows install a root as **DER**: a PEM
file named `.crt` is refused there with "ungültiges Profil" or an
invalid-format message. The platform therefore serves
`http://ca.<domain>/root.cer` (DER, the same certificate — `full-function.sh`
compares the fingerprints). Download that file, import it and compare the
SHA-256 fingerprint with the one the installer printed:

- iOS/iPadOS: open it, then Settings → General → VPN & Device Management →
  install the profile, then enable it under Certificate Trust Settings.
- Android: Settings → Security → Encryption & credentials → Install a
  certificate → CA certificate.
- Windows/macOS/Linux: import into the system trust store.

### Dashboard sign-in with TOTP (phase E)

No browser certificate is needed any more — on any device and any browser
(iPhone/iPad included, no Safari workaround). The sign-in is password plus a
TOTP code from an authenticator app (Bitwarden, KeePassXC, Vaultwarden and any
RFC 6238 app). Per device: install the platform root (above), open
`https://ai-ploy.<domain>/`, sign in. The account is created with the one-time
setup code from the host; the first login then shows the TOTP secret once: as a
**QR code** (scan it with the authenticator app), as base32 text and as
`otpauth://` URI — confirm with the first code of the app. Re-enrollment is on the account page (current password
required): the page „TOTP neu einrichten" starts the enrollment, the page that follows shows the
secret (QR code, base32 text and `otpauth://` URI) and the confirmation with the first code of
the app finishes it. **Lost authenticator:** mint a new setup code on the host
(`aiployd operator setup-code`) — the reset sets a new password and clears the
TOTP seed, the next login enrolls afresh. `aiployd operator set` clears the
seed the same way.

Cleanup after the upgrade: browser certificates and the dedicated `browser`
token issued before phase E stay in the database but are no longer needed.
Revoke them by hand when convenient: `aiploy mtls revoke <serial>` for each
browser certificate on the mTLS page, then revoke the `browser` token. (The
enroll host now serves only agent enrollment; `aiploy mtls export-p12` is
gone.)

**Agent machines:** mint token + enrollment token together on the dashboard
page „Token & mTLS" („Agent einrichten (ein Schritt)"), save the shown setup
file (mode 0600), and run the agent installer with `--setup-file <file>` — or
enroll by hand with `aiploy mtls enroll --enroll-token-file <file>` (or
`AIPLOY_ENROLL_TOKEN`).

The guarded switch refuses `exposure: public` until at least one client
certificate is enrolled (`409 client_certificate_missing`) — enroll an agent
first (dashboard „Token & mTLS" → „Agent einrichten"). ACME stays HTTP-01
only and untested until a real domain exists.

### Troubleshooting: "Caddy admin socket fehlt"

`GET /v1/health` reports `caddy: "admin socket fehlt"` when
`/run/caddy/admin.sock` is missing. Causes: the bootstrap Caddyfile spelled the
admin address differently than aiployd renders it (fixed 2026-12-22 — the
installer now writes `admin unix///run/caddy/admin.sock`, identical to the
render, and checks the socket after aiployd's first reload), or Caddy is not
running. Remedy: `systemctl restart caddy` — Caddy then starts from the
persisted Caddyfile (admin address and routes); if the routes are stale,
restart `aiployd` as well, whose first reload re-renders them. Then re-run the
installer if the socket check failed during an upgrade.

## Agent-UI (optional)

The web UI of the agent (OpenCode + OMOS) runs as a container on the hosting
host. Since 2026-12-25 it is **embedded in the dashboard**: the interface is
served under `https://ai-ploy.<domain>/agent/` and hangs on the session of the
operator (password + TOTP — the account of the dashboard). The own address and
the own gate of the agent-UI are gone; the container itself stays as it is. It
is optional: without it the platform works exactly as before, and the agent
machine is unaffected. Plan: `docs/plan/agent-ui.md`; decisions:
`docs/adr/0004-agent-ui-container.md` and
`docs/adr/0005-agent-cockpit-dashboard.md`; contract:
`docs/spec/08-agent-cockpit.md`.

### Installation

```bash
# on the hosting host:
curl -fsSL <release-url>/install-agent-ui.sh | sudo bash -s -- \
  --api https://api.example.com \
  --ca-fingerprint sha256:<from-host-installer> \
  --setup-file /root/agent.setup \
  --release <release-url>
```

The installer is independent of the host installer (it may be run later). It
writes `/etc/aiploy/agent-ui.env` (0600 root: `OPENCODE_PASSWORD`,
`AIPLOY_AGENTUI_BASIC`, `AIPLOY_PRESET`), the compose file
`/etc/aiploy/agent-ui/compose.yaml` (from the signed release asset, checked
against the hardening list) and the staged secrets under
`/var/lib/aiploy/agent-ui/secrets`, builds the image, creates the network
`aiploy-agent-ui` (subnet `10.99.0.0/24`), starts the container, probes
`http://127.0.0.1:4097/api/info`, writes the marker file
`/etc/aiploy/agent-ui.conf` and names the URL of the cockpit
(`https://ai-ploy.<domain>/agent/`).

Afterwards the Caddy drop-in must carry the line
`EnvironmentFile=-/etc/aiploy/agent-ui.env` (the host installer writes it; when
the agent-UI is installed later it has to be added by hand):

```bash
grep -q '^EnvironmentFile=' /etc/systemd/system/caddy.service.d/aiploy.conf || \
  echo 'EnvironmentFile=-/etc/aiploy/agent-ui.env' >> /etc/systemd/system/caddy.service.d/aiploy.conf
systemctl restart caddy
```

`aiployd` must know the agent container and the file with the Basic header —
two start-up settings in `/etc/aiploy/config.yaml`. The installer writes them
no more, the defaults apply:

```yaml
agent_ui_container: aiploy-agent-ui          # the name of the container
agent_ui_env_file: /etc/aiploy/agent-ui.env  # the file with the Basic header
```

The upstream `127.0.0.1:4097` is a constant of the render, not a setting. After
a change of these keys: `systemctl restart aiployd`. The route `/agent/` is
rendered with the dashboard block, and the persisted Caddyfile is verified at
the start — a missing route refuses the start with a message naming the missing
part.

### The interface stays empty (401 on every request)

Symptom: the frame in the dashboard shows the OpenCode **pairing page**
("Connect to a server") instead of the application, or it stays empty. The
cause: **the requests of the interface reach the OpenCode server without a
valid Basic header** (the server answers 401) — the password in
`/etc/aiploy/agent-ui.env` and the Basic header do not match.

Check (on the host):

```bash
# 1. Does Caddy know the variable? (the environment is only read at the start)
PID=$(pgrep -x caddy | head -1)
tr '\0' '\n' < /proc/$PID/environ | grep -c '^AIPLOY_AGENTUI_BASIC='

# 2. Does the OpenCode server accept that header? (directly, without Caddy)
curl -s -o /dev/null -w '%{http_code}\n' \
  -H "Authorization: $(sed -n 's/^AIPLOY_AGENTUI_BASIC=//p' /etc/aiploy/agent-ui.env)" \
  http://127.0.0.1:4097/api/info
```

Both must answer `1` and `200`. If the first answers `0`, the drop-in of
Caddy was not re-read:

```bash
systemctl daemon-reload && systemctl restart caddy
```

**Never a reload** — a reload does not re-read the environment of the
service. After every change of `/etc/aiploy/agent-ui.env` the same
applies (a rotation of the OpenCode password).

The variable holds the **complete header value** (`Basic <base64>`); the
rendered Caddyfile must not put another `Basic ` in front of it.

### Name resolution of the web UI

The interface has **no own hostname** any more — it hangs under the dashboard
host `ai-ploy.<domain>`, which the host installer already resolves:

- with the DNS mode `install` (dnsmasq on the host) the whole zone
  `address=/<domain>/<host-ip>` already covers it — nothing to do;
- with an external DNS the wildcard `*.<domain>` of the host installer
  covers it; a zone without a wildcard needs its own
  `ai-ploy.<domain> A <host-ip>` record;
- clients that resolve the name through the public DNS instead of the
  dnsmasq of the host need a host entry (`/etc/hosts`), exactly like
  `api.<domain>`.

Without the entry the browser lands on an address that does not belong to the
platform.

### Update of the container

The image is built locally from the release assets; the update is a new run of
the installer (it is idempotent):

```bash
curl -fsSL <release-url>/install-agent-ui.sh | sudo bash -s -- \
  --api https://api.example.com --ca-fingerprint sha256:<hex> \
  --setup-file /root/agent.setup --release <new-release-url>
docker ps --filter name=aiploy-agent-ui
docker logs --tail 50 aiploy-agent-ui
```

The compose project lives in `/etc/aiploy/agent-ui/compose.yaml`:

```bash
docker compose -f /etc/aiploy/agent-ui/compose.yaml ps
docker compose -f /etc/aiploy/agent-ui/compose.yaml logs --tail 50 opencode
```

The container alone is restarted with `docker restart aiploy-agent-ui` (the
volumes — data, config, work, git, secrets — stay untouched); a new image needs the
installer run above.

### Rotation of the password

Two passwords are involved:

- **The operator account** — the account of the dashboard; the embedded
  interface hangs on its session. The reset is the setup code on the host:
  ```bash
  aiployd operator setup-code --ttl 24h   # shown once
  ```
  The code sets a new password and clears the TOTP seed; the next login
  enrolls afresh.
- **The OpenCode password** of the container — the Basic auth that Caddy
  injects; the browser never sees it. It lives in
  `/etc/aiploy/agent-ui.env` together with the matching Basic header. The
  installer rotates it:
  ```bash
  curl -fsSL <release-url>/install-agent-ui.sh | sudo bash -s -- \
    --api https://api.example.com --ca-fingerprint sha256:<hex> \
    --setup-file /root/agent.setup --release <release-url> --rotate-password
  ```
  A re-run without `--rotate-password` keeps the existing password. After a
  manual change of the file (both lines `OPENCODE_PASSWORD` and
  `AIPLOY_AGENTUI_BASIC` must match) the container and Caddy have to read it
  again:
  ```bash
  docker restart aiploy-agent-ui    # the server reads the new password
  systemctl restart caddy           # Caddy reads the new Basic header
  ```
  The file stays 0600 root; the password appears in no output.

One property of the account is worth knowing:

- **One seed, one replay guard.** The dashboard and the embedded interface use
  the same account and the same seed (one encrypted credential). A code that
  was accepted once cannot be used again within the same 30-second step —
  wait for the next code.
- **The enrollment never overwrites.** If a seed is already enrolled, the
  enrollment page refuses to replace it (the authenticator of the operator
  would break). The explicit replacement happens on the account page of the
  dashboard.

### Restart

```bash
docker restart aiploy-agent-ui   # the container
systemctl restart aiployd        # the route /agent/ (re-rendered from the configuration)
systemctl restart caddy          # only after a change of the env file or of the drop-in
```

### Emergency stop

The agent-UI is a surface, not a dependency: stopping the container leaves the
platform untouched — the API stays reachable, the environments keep running,
the agent machine keeps working. The agent loses only its work surface.

```bash
docker stop aiploy-agent-ui
```

Caddy then answers 502 for `/agent/` (the container is gone; a request without the
session of the operator gets the redirect to the sign-in); the dashboard itself stays
reachable. The firewall exception stays as long as the marker file exists; to close
it as well:

```bash
rm -f /etc/aiploy/agent-ui.conf
systemctl restart aiploy-firewall.service   # the unit is RemainAfterExit: restart re-applies the rules
```

### Removal of the agent-UI

```bash
# stop and remove the container, the network and the five volumes
# (the env file must still exist for compose — remove it below):
docker compose -f /etc/aiploy/agent-ui/compose.yaml down --volumes
rm -f /etc/aiploy/agent-ui.conf      # the firewall exception disappears with it
rm -rf /var/lib/aiploy/agent-ui       # the staged secrets of the container
```

The route `/agent/` stays in the rendered configuration — it belongs to the
dashboard block. Without the container the page of the project says so (the
agent is not available); the platform itself is untouched:

```bash
systemctl restart aiployd             # the route is re-rendered (without the container it answers 502)
rm -f /etc/aiploy/agent-ui.env        # optional: the Basic header of the container
```

The line `EnvironmentFile=-/etc/aiploy/agent-ui.env` in the Caddy drop-in can
stay: the leading `-` keeps Caddy starting when the file is gone.

### Troubleshooting

| Symptom | Cause | Remedy |
|---|---|---|
| 502 on `/agent/` | the container does not run, or the published port does not match the upstream of the render (`127.0.0.1:4097`) | `docker ps --filter name=aiploy-agent-ui`; `docker logs --tail 50 aiploy-agent-ui`; the port must be `127.0.0.1:4097` in the compose file |
| The frame answers with a redirect to the sign-in | the session of the operator is missing or expired — Caddy asks the dashboard before every request of the interface | sign in in the dashboard (`https://ai-ploy.<domain>`) and reload the page |
| The interface stays empty (the pairing page of OpenCode instead of the application) | the requests of the interface reach the OpenCode server without a valid Basic header — the drop-in of Caddy lacks the `EnvironmentFile` line, or the password in `/etc/aiploy/agent-ui.env` and the Basic header do not match | `grep '^EnvironmentFile=' /etc/systemd/system/caddy.service.d/aiploy.conf`; `grep '^AIPLOY_AGENTUI_BASIC=' /etc/aiploy/agent-ui.env`; `docker restart aiploy-agent-ui`; `systemctl restart caddy` |
| The project-scoped token fails (the agent gets 404 on the API) | the agent was not set up in the dashboard — the directory of the project has no token and no configuration | the page of the project → „Agent einrichten"; afterwards a session can be started |
| `aiployd` refuses to start | the persisted Caddyfile has no route `/agent/*` | the message names the missing part; correct the configuration and restart `aiployd` (it re-renders the file) |

## Backup and Restoration

Back up three things separately:

1. **Platform state** (database, master key, deploy keys, CA files):
   ```bash
   /usr/local/bin/aiployd backup-state /path/backup-YYYYMMDD
   chmod -R go-rwx /path/backup-YYYYMMDD   # contains keys!
   ```
2. **beta and production volumes:** via the API (`POST …/environments/{env}/backups`,
   operator) in addition to the daily job; production additionally before every promote;
   repository under `/var/lib/aiploy/backups/restic`,
   passphrase in `/etc/aiploy/restic-passphrase` (back up separately!).
3. **Project data** outside the platform (Git repos on GitHub): dev/preview
   can be redeployed at any time.

Restoration on a new host:

1. Run host installer with the same domain (and the same `--ca-*` trio when
   the installation runs with an offline CA).
2. Stop services: `systemctl stop aiployd caddy`.
3. Copy `aiploy.db` and `master.key` from the state backup to `/var/lib/aiploy/`,
   restore `keys/` and `config.yaml` to `/etc/aiploy/config.yaml` or
   `/var/lib/aiploy/keys/`. **Important:** beforehand remove
   `aiploy.db-wal` and `aiploy.db-shm` of the fresh installation,
   otherwise the old WAL file overwrites the restored database
   (experienced in the restore drill).
4. Restore **`pki/`** into `/var/lib/aiploy/pki/` — the offline CA
   (`root.crt`, `intermediate.crt`, `intermediate.key`) **and the client CA**
   (`client-ca.crt`, `client-ca.key`) live there — and restore the rendered
   **`Caddyfile`** into `/var/lib/aiploy/caddy/Caddyfile`. The state backup
   always contains `pki/` and `ca/` (since the restore drill on 2026-12-21;
   older backups written in offline mode have only `ca/`, which then holds
   the same files). **Without the client CA aiployd refuses to start** as
   soon as the restored database holds client certificates.
   On an installation with the managed CA (no `--ca-*`), restore `ca/`
   instead into `/var/lib/caddy/.local/share/caddy/pki/authorities/local/`
   (create the directory, `chown caddy:caddy`, files 0600) — without it
   Caddy generates a **new** CA on the next start and every client fails.
5. Fix modes and ownership **before Caddy starts**:
   ```bash
   chown -R root:root /var/lib/aiploy/pki
   chmod 0755 /var/lib/aiploy /var/lib/aiploy/pki
   chmod 0644 /var/lib/aiploy/pki/*.crt
   chmod 0640 /var/lib/aiploy/pki/intermediate.key && chgrp caddy /var/lib/aiploy/pki/intermediate.key
   chmod 0600 /var/lib/aiploy/pki/client-ca.key
   chown root:root /var/lib/aiploy/caddy/Caddyfile && chmod 0640 /var/lib/aiploy/caddy/Caddyfile && chgrp caddy /var/lib/aiploy/caddy/Caddyfile
   rm -rf /var/lib/caddy/.local/share/caddy/certificates/local   # stale leaves
   ```
6. `systemctl start caddy aiployd` — routes are regenerated from the DB; the
   installer's caddy readability checks pass again (intermediate.key 0640
   root:caddy is exactly what they expect).
7. beta volumes: restore restic repository and passphrase, then via
   API `POST …/backups/{id}/restore` (operator) for each beta environment.

### Off-Host Backups

Optional; configured in the host installer:

```bash
bash install/install-host.sh --domain example.com \
  --restic-repo sftp:storage:/srv/aiploy/restic \
  --offhost-target storage:/srv/aiploy/state \
  --offhost-ssh-key /root/.ssh/id_ed25519_backup
```

**State backup** (`aiployd backup-state`, mirrored by rsync over SSH):

- Script `/etc/aiploy/aiploy-state-backup.sh`, timer `aiploy-state-backup.timer`
  (daily 03:23, up to 20 minutes jitter), configuration `/etc/aiploy/offhost-backup.env`
  (0600, `AIPLOY_OFFHOST_TARGET`, optional `AIPLOY_OFFHOST_SSH_KEY`).
- Local: `/var/lib/aiploy/backups/state/{current,previous}` and
  `restic-passphrase` (0600, host only).
- Target: `<target>/current` (latest run) and `<target>/previous` (run before), each
  with a `SHA256SUMS` manifest; the copy is verified against it after every rsync.
  The restic passphrase is moved out of the backup before the sync and is never copied.
- **What the mirror carries.** Besides the database, master key and deploy keys it
  contains `ca/` and `pki/`: the offline root certificate, the **intermediate key**
  (it can issue server certificates for the platform's names) and — since phase C2 —
  the **client CA key** (`client-ca.key`), with which anyone holding the copy can mint
  client certificates for the mTLS factor. Whoever can read the off-host target can
  therefore impersonate the platform to agents that trust the root. Protect the target
  like the host itself (restricted SSH account, encrypted storage, retention that
  matches the validity of the root); the manifest verification protects integrity,
  not confidentiality.
- The target needs SSH, rsync and coreutils. The script uses
  `-o BatchMode=yes -o StrictHostKeyChecking=accept-new`: the first contact trusts the
  host key once, a changed key aborts the run.
- Manual run: `sudo /etc/aiploy/aiploy-state-backup.sh` — exit 0 means created,
  copied and verified.

**Restic repository off-host:**

- `backup_repo` may be a restic URL (`sftp:…`, `s3:…`, `rest:…`). aiployd never creates
  a local directory for it and initializes it with `restic init` on first use. The host
  installer aborts if the repository can neither be opened nor initialized.
- Credentials come from `/etc/aiploy/restic.env` (0600, one `KEY=VALUE` per line,
  parsed and never sourced, passed to restic as environment and never as arguments),
  e.g. `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_DEFAULT_REGION` for S3. A
  malformed line aborts the backup and names file and line number.
- SFTP uses the SSH configuration of root — OpenSSH reads the home directory of the
  passwd entry (`/root/.ssh/config`), not `$HOME`. restic 0.18 has no environment
  variable for the SFTP command; use a host alias:

  ```bash
  cat >> /root/.ssh/config <<'EOF'
  Host storage
    HostName storage.example.com
    User backup
    IdentityFile /root/.ssh/id_ed25519_restic
    BatchMode yes
    StrictHostKeyChecking yes
  EOF
  ssh-keyscan -H storage.example.com >> /root/.ssh/known_hosts
  ssh storage true          # once, to confirm the login
  # installer: --restic-repo sftp:storage:/srv/aiploy/restic
  ```

- Check: `RESTIC_REPOSITORY=<repo> RESTIC_PASSWORD_FILE=/etc/aiploy/restic-passphrase
  restic check` (plus the variables from `restic.env`), then `restic snapshots`.

**Restore from the off-host copy:**

1. `systemctl stop aiployd`.
2. Copy `<target>/current/aiploy.db` and `master.key` to `/var/lib/aiploy/`
   (remove `aiploy.db-wal` and `aiploy.db-shm` of the fresh installation first),
   `keys/` to `/var/lib/aiploy/keys/`, `config.yaml` to `/etc/aiploy/config.yaml`,
   `ca/` to the CA directory if the CA is to be kept.
3. Restore the restic passphrase from the host copy
   `/var/lib/aiploy/backups/state/restic-passphrase` (or from the separate operator
   record) to `/etc/aiploy/restic-passphrase`.
4. `systemctl start aiployd caddy`.
5. Comparison check: open both databases and compare, for example
   `python3 -c "import sqlite3;print(sqlite3.connect('/var/lib/aiploy/aiploy.db').execute('select count(*) from projects').fetchone())"`
   against the same query on `<target>/current/aiploy.db`; `restic check` for the
   volume repository.

`install-host.sh --uninstall` removes the units and the script; `offhost-backup.env`
and `restic.env` are kept (removed with `--purge`).

## Offline Root CA (phase C1)

The root key of the platform CA never touches a host. The operator keeps it
offline and the host holds only an intermediate it may rotate.

```bash
# on the operator's machine (offline):
aiploy ca init-root --out ~/aiploy-ca --days 3650        # root.crt + root.key (0600, stays offline)
aiploy ca issue-intermediate --root-cert ~/aiploy-ca/root.crt \
  --root-key ~/aiploy-ca/root.key --out ~/aiploy-ca/int-2026 --days 1825
aiploy ca verify --root-cert ~/aiploy-ca/root.crt \
  --intermediate-cert ~/aiploy-ca/int-2026/intermediate.crt \
  --intermediate-key ~/aiploy-ca/int-2026/intermediate.key
```

Install on the host (all three files, never the root key):

```bash
bash install-host.sh --domain example.com \
  --ca-root-cert ~/aiploy-ca/root.crt \
  --ca-intermediate-cert ~/aiploy-ca/int-2026/intermediate.crt \
  --ca-intermediate-key ~/aiploy-ca/int-2026/intermediate.key
```

- Files: `/var/lib/aiploy/pki/` (0755) with `root.crt` 0644,
  `intermediate.crt` 0644, `intermediate.key` 0640 root:caddy.
- The installer prefights the chain, the key/certificate match, `CA:TRUE` and
  the validity (abort on expiry, warning below 30 days) with openssl before it
  copies anything, and checks that `caddy` can read the files.
- **Handover ordering** (learnt in the test-03 migration): aiployd restarts
  first and must answer `/v1/ping` — only then does the installer stop Caddy,
  clear the leaf cache `/var/lib/caddy/.local/share/caddy/certificates/local`
  (Caddy keeps cached leaves across a reload, spike S-C1-d) and start Caddy
  again. Clearing the cache or restarting Caddy **before** aiployd's first
  reload leaves old-CA leaves in place and the platform serving a chain
  clients reject. The installer then verifies the served chain against the
  installed root and aborts with hand-fix instructions if it does not verify:
  ```bash
  openssl s_client -connect 127.0.0.1:443 -servername ca.example.com \
    -CAfile /var/lib/aiploy/pki/root.crt -verify_return_error </dev/null
  # must contain: Verification: OK
  ```
  The probe uses `ca.<domain>`: the API host requires a client certificate
  when mTLS is enabled and rejects the probe handshake. After a rotation the
  installer additionally checks that the served leaves are issued by the
  installed intermediate (the old one chains to the same root).
- Switching a managed installation to offline is allowed; every client must
  fetch the new root from `http://ca.<domain>/root.crt` afterwards.

**Re-runs of an offline host (do not pass the trio "just in case"):** a
re-run without `--ca-*` options keeps `ca_mode: offline` and the existing
`ca_dir` (the installer aborts when the three files are missing there and
verifies chain, key match and validity of the kept CA); no CA handover runs
and the root fingerprint is unchanged. The existing config is parsed
YAML-tolerantly (quotes/comments/indentation); an unusable `ca_mode` or
`mtls_mode` value aborts instead of falling back. Configuration keys the run
does not set (`mtls_enroll_cidrs`, `mtls_cert_ttl_hours`, `volume_*`,
`github_api_url`, `monitor_*`, `backup_restic_env_file`) are carried over into
the rewritten config — `domain`, `exposure`, `tls_mode`, `acme_email` and
`backup_repo` are NOT carried (they follow the options), a carried key can be
changed but not cleared through the installer, and custom keys the installer
does not know are **not** preserved and must be re-added by hand after the
run.

**Rotate the intermediate** (the root stays): issue a new intermediate from
the same root (command above, new `--out` directory), re-run the installer
with the new trio. The installer detects the changed intermediate and performs
the handover **after aiployd's first reload** (so the new Caddyfile is
loaded): stop Caddy, clear
`/var/lib/caddy/.local/share/caddy/certificates/local` — clearing alone or a
restart before the reload is not enough, because Caddy keeps cached leaves
across a reload and would serve `leaf → old intermediate → old root` while
`ca.<domain>` already publishes the new root — then start Caddy again and
verify the served chain (`openssl s_client … -CAfile
/var/lib/aiploy/pki/root.crt -verify_return_error` must report
`Verification: OK`). Clients that only hold the root notice nothing.

**What a restore needs:** the state backup contains `pki/` (offline CA **and**
client CA) and the rendered `Caddyfile` — restore both and set the modes
(0640 root:caddy for the intermediate key, Caddyfile 0640 group caddy)
**before** Caddy starts; see "Backup and Restoration" above.

## mTLS (phase C2)

With `mtls_mode: required` every API request needs a client certificate
**and** the API token; the certificate is bound to exactly one token.

**Mint an enrollment token** (operator, on the host):

```bash
aiploy mtls enroll-token --token-id tok_agent01 --label "test-04"
# or directly:
curl -sS -X POST http://127.0.0.1:8080/v1/mtls/enroll-tokens \
  -H "Authorization: Bearer <operator token>" -H 'Content-Type: application/json' \
  -d '{"token_id":"tok_agent01","label":"test-04"}'
```

The secret is shown once, stored hashed, default TTL 60 minutes, single use
(per token, up to five active certificates).

**Enroll an agent** (on the agent machine):

```bash
bash install-agent.sh --api https://api.example.com --ca-fingerprint sha256:<hex> \
  --token-file agent.token --enroll-token-file /path/enroll-secret
# or manually:
aiploy mtls enroll --enroll-token-file /path/enroll-secret --label "$(hostname)"
```

The key is generated locally and never leaves the machine (only the CSR
does); `client.crt`/`client.key` land next to `~/.config/aiploy/config.json`
and `client_cert`/`client_key`/`enroll_url` are written into it (0600).

**Renewal** is automatic: before a request, when less than a third of the
certificate lifetime remains (`mtls_cert_ttl_hours`, default 168 h) — also
inside the long-running MCP process. An **expired** certificate cannot renew
itself: the API answers 401, and the operator mints a fresh enrollment token
for a new enrollment.

**Revocation** (`aiploy mtls list`, `aiploy mtls revoke <serial>`, operator):
takes effect immediately at the application layer (the binding check rejects
the certificate), while the TLS handshake itself still succeeds until the
certificate expires or Caddy restarts. Revoking a token revokes its
certificates.

**Check from another machine** after enabling `required`:

```bash
# must FAIL (TLS handshake without client certificate):
curl -sS --cacert root.crt https://api.example.com/v1/ping
# must succeed (client certificate + token, as the client uses them):
aiploy ping && aiploy whoami
```

The host installer runs the first check itself (pinned to loopback) and
prints a prominent warning when the API still answers without a certificate.

**Client-CA rotation** (compromise of `client-ca.key`, or after a
purge/restore without the client CA): remove `client-ca.crt`/`client-ca.key`
from `pki_dir` and restart aiployd (it creates a fresh client CA; the old one
must be removed as a pair). Every agent must **enroll again** — issued
certificates of the old CA are invalid. Rotation is not automated.

## GitHub App Instead of Deploy Keys (phase C6)

One App for the platform, installations per repository. Deploy keys stay for
SSH remotes and other hosts.

1. Create the GitHub App (GitHub → Settings → Developer settings → GitHub
   Apps): permission *Contents: Read-only*, no webhook; download the private
   key PEM and note the numeric App ID. Install the App on the repositories.
2. Store it: `curl -X POST …/v1/github-app -d '{"app_id":"123","private_key":"-----BEGIN RSA PRIVATE KEY-----\n…"}'`
   with an operator token; check with `GET /v1/github-app` (fingerprint only).
3. Assign per project: `PUT /v1/projects/{p}/github {"installation_id": 456}`;
   for `https://github.com/…` URLs without an id the platform resolves the
   installation itself (the App must be installed on the repository).
4. Rotation: new key in GitHub, repeat step 2; the token cache follows.
   `DELETE /v1/github-app` drops every project back to the deploy-key path.

Tokens are minted per deployment (RS256 App JWT → installation token,
`contents: read`, one hour, refreshed five minutes before expiry) and reach
git only through the environment; they never appear in argv, files or logs.
`github_api_url` in the config points at the API (default
`https://api.github.com`). Verified live 2026-12-21 against a real App with `contents: read` only
(private test repository; deploy and both reconcilers over the installation
token, no token in logs, checkouts or responses).

## Egress Allowlists (phase C3)

An environment whose `aiploy.yaml` has `egress.allow` may reach the configured
DNS resolver and the listed destinations on the listed ports; everything else
is dropped. The rules follow the manifest of the current deployment — an
allowlist change is a normal deployment. Enforcement lives in the chain
`AIPLOY-ENV` (jumped from `DOCKER-USER` before `AIPLOY-FWD`) with one chain
`AIPLOY-ENV-<hash>` per environment and ipsets `aiploy-egress-<hash>*` for the
allowed destinations; aiployd reconciles them at startup, after every
deployment, on destroy and every 60 s. `install/firewall.sh` only creates the
dispatch chain when it is missing and never flushes it or the environment
chains, so the timer re-runs do not switch the allowlists off.

```bash
iptables -S AIPLOY-ENV                 # one jump per environment subnet
iptables -nL AIPLOY-ENV-<hash>         # conntrack, DNS, ipset matches, DROP
ipset list aiploy-egress-<hash>        # allowed destinations (600 s timeout)
```

`<hash>` is the first ten hex digits of `sha256("<project>/<kind>/<branch>")`.
After a Docker restart, a firewall re-run or a manual change the loop repairs
the jumps within one interval. A deployment whose allowlist cannot be
enforced (iptables or `ipset` missing) fails closed with `egress_unavailable`.

- **Protected ranges:** entries overlapping `10.0.0.0/8`, `172.16.0.0/12`,
  `192.168.0.0/16`, `169.254.0.0/16` fail with `egress_rule_protected` (entry
  and range in the message); only `egress_allow_private: true` accepts them
  and audits `egress.private_allowed` per environment and entry. A hostname
  that resolves into a protected range is dropped from the set (log line).
- `invalid_egress_rule` = malformed entry — fix `aiploy.yaml`.
- Audit `egress.rules_unknown` (503): the allowlist of the current deployment
  could not be read (git error, corrupted manifest) — the environment keeps
  its last rules. Check
  `git -C /var/lib/aiploy/work/<p>/<k>/repo show <sha>:aiploy.yaml`.
- Audit `egress.rules_protected` (403): the current manifest contains a
  protected-range entry after the opt-in was turned off — the environment's
  rules were removed and the stack runs under the platform default until a
  deployment with a compliant allowlist succeeds. The protected ranges also
  cover `100.64.0.0/10` (CGNAT), identical to `LAN_NETS` in `firewall.sh`.
- Audit cadence: `egress.rules_unknown` at most one row per environment and
  ten minutes (log line every pass — `journalctl -u aiployd` for the cause);
  the installed set members are refreshed while the rules are unknown.
- **Kill switch** `AIPLOY_EGRESS=false` (environment of the aiployd unit)
  removes the egress chains, jumps and sets of **all** environments on the
  next pass (≤ 60 s); allowlisted stacks then run with the platform default.
  Re-enabling: unset the variable, restart aiployd; the loop rebuilds the
  rules of the current deployments.

Limitations: DNS tunneling through the platform resolver stays possible; the
build phase is not filtered; hostname entries follow the answers of the
platform resolver (`dns_addr`), which can differ from what a container gets
for CDN destinations — use CIDR entries there; port entries are TCP only.

The rules of a new deployment are applied right after the stack is started
(before the health check), so a first deployment is never unfiltered.

## Volume Quotas (phase C4)

Quotas come from `volumes.<key>.size` in the project's `aiploy.yaml` or from
the platform default `volume_default_quota` (0/empty = unlimited). A manifest quota may
only lower the platform default: the effective quota is the smaller of the
manifest value and `volume_default_quota` — an agent over its quota cannot
raise the limit itself. Usage is
measured with `du -sB1` (allocated disk usage) before every build and every
`volume_check_interval_sec` (default 300, minimum 30).

- Over quota: the deployment fails with `volume_quota_exceeded` before the
  stack is touched (the message names volume, usage and quota); the loop sets
  `last_error` on the environment, writes the audit entry
  `volume.quota_exceeded` and calls `monitor_webhook_url`. Repeat
  exceedances do not alarm again.
- `volume_quota_action: stop` additionally stops the containers of the project
  by compose label (`docker ps -q --filter label=com.docker.compose.project=<p>`
  for the base project and both slots, then `docker stop` with the found ids;
  the compose model is not loaded, so stacks that require variables stop as
  well; a project without running containers is skipped).
  **A stopped stack is not restarted automatically** — deploy once to bring it
  back. The block message names the clamp when a manifest quota was limited
  by the platform default.
- Back under quota: audit entry `volume.quota_ok`, error cleared. An error
  written by the monitor or the pipeline in the meantime is kept.

```bash
sqlite3 /var/lib/aiploy/aiploy.db "select volume_key, quota_bytes, last_bytes, exceeded_at from volume_quotas"
```

The measurement is not a filesystem cap (the test host is ZFS with overlayfs):
a volume can exceed its quota by what it writes between two checks, and
compressed or sparse files count less than their apparent size.

**Transient credential directories.** A deployment keeps its registry login
(`docker-config/`) and build secrets (`build-secrets/`) only inside the
environment work directory and removes them when the deployment ends. If
aiployd dies mid-deployment (crash, SIGKILL) they can remain — aiployd sweeps
them at every start-up (synchronously, before the loops) and with the daily
cleanup. Everything in those directories is transient; the next deployment
recreates them. Work directories with a queued or running deployment are
skipped; the start-up sweep runs before queued deployments are restarted.

## Private Registry Credentials and Build Secrets (phase C7)

Per project, operator only, stored encrypted, never returned by the API.

```bash
curl -X PUT …/v1/projects/shop/registry -d '{"host":"registry.example.com:5000","username":"deploy","password":"…"}'
curl -X PUT …/v1/projects/shop/build-secrets -d '{"NPM_TOKEN":"ghp_…"}'
```

- The agent references build secrets with `build.secrets` (short or long
  form); BuildKit mounts them via `RUN --mount=type=secret,id=…`. A missing
  reference fails with `build_secret_missing` — store the secret or fix the
  compose file.
- `registry_login_failed` with "unauthorized": password or token wrong or
  expired — rotate with the same PUT (upsert per host).
- Rotation: PUT again; removal: DELETE. Both audited (`registry.set/delete`,
  `build_secret.set/delete`); deleting a project deletes its credentials.
- Limits: 20 build secrets per project, 64 KiB per value; the secret files
  exist only during a deployment (0600 under `<work>/build-secrets/`), the
  `DOCKER_CONFIG` directory (`<work>/docker-config/`, 0700) likewise.
- The policy check runs against a name-only stub
  (`secrets.external.generated.yaml`, `external: true`); it never sees the
  secret files or values. The stub is removed right after the check.
- For a private registry over plain HTTP the daemon needs the registry in
  `insecure-registries` (test setups only); for HTTPS with a private CA put
  the CA into `/etc/docker/certs.d/<host>/ca.crt`.

## Token Rotation

```bash
# Create new agent token (operator), revoke old one:
aiploy ... # client with operator token:
POST /v1/tokens {"name":"agent-2026-12","role":"agent"}
DELETE /v1/tokens/{old-id}
```

Afterwards update `~/.config/aiploy/config.json` on the agent machine with the new
token (or run the installer again with `--token-file`).
Bootstrap tokens are only present at first start in
`/var/lib/aiploy/bootstrap-tokens.txt` (mode 600); after the first
setup, store the original securely and delete the file.

## CA Rotation

There is no revocation for a private root. Rotation means:

1. Create a new CA: back up/remove the Caddy data directory of the CA and
   `systemctl restart caddy` (Caddy creates a new root) — or planned
   rotation via an intermediate signed by an offline root (later
   hardening option, see `docs/spec/06-sicherheit.md`).
2. Distribute new root under `ca.<domain>/root.crt`; output fingerprint to the
   agent installers. Clients install the new root additionally
   or replace the old one (`update-ca-certificates` after replacing the file
   `/usr/local/share/ca-certificates/aiploy.crt`).
3. Remove old root from the trust stores.

## Incident Response (Host Compromised)

1. Disconnect network from the host or block API/ports (firewall, router).
2. Stop `aiployd` and Caddy; take a snapshot of the host for analysis.
3. Revoke all tokens (DB is part of the backup; set up anew if necessary).
4. Revoke/rotate deploy keys in GitHub for all projects (read-only,
   but abusable for reading the repos).
5. Rotate all secrets of all environments (API `PUT …/secrets`).
6. Treat CA as compromised: set up new CA (see above), have clients
   trust it anew.
7. Check beta backups from the restic repository (`restic check`), rotate
   passphrase if it was on the host.

## Known Limits (as of 2026-12-22)

- production runs on the same instance as the operator-only fourth environment
  (agents excluded); the original A1 machine boundary no longer applies.
- The dashboard has exactly one operator account; the audit shows "dashboard"
  plus the source address, not a person.
- preview/beta deployments run in place (blue-green covers only the web
  service of an eligible stack), so a switch can be a brief interruption;
  production should always run blue-green (see above).
- ACME mode (`tls_mode: acme`) uses HTTP-01 and is untested against a real
  domain; for local domains use internal mode.
- One Docker network per environment: with Docker's default address pools a host runs
  out of networks at roughly 30 environments (`all predefined address pools have been
  fully subnetted`, observed on test-03 on 20.12.2026). Destroy unused environments or
  configure larger `default-address-pools` in `/etc/docker/daemon.json`.
- Ubuntu is provided for in the installer, but conclusively verified only on Debian 13 in
  LXC containers (see `docs/plan/verifikation.md`).
