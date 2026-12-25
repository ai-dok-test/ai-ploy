# ai-ploy — Agent-operable hosting platform for web apps

Self-hosted platform through which AI coding agents (OpenCode + oh-my-opencode-slim)
independently create projects and environments via API, deploy docker-compose stacks,
and receive a working HTTPS URL per environment. Humans do not click along.

Environments: `dev` (agent decides), `preview` (follows `main` via reconciler),
`beta` (follows the newest `v*-beta.*` tag), `production` (follows stable tags —
rolled out by the operator from the dashboard; agents never get there).

## Architecture in one sentence

Two machines: agent machine (OpenCode/OMOS/`aiploy` MCP client) and hosting host
(`aiployd` control in Go + SQLite, Docker Compose v2, Caddy with internal CA,
optional dnsmasq). Between them only the HTTPS API — no SSH, no Docker socket.

## Quick start

Hosting host (fresh Debian 13 / Ubuntu 24.04 machine):

```bash
REL=https://github.com/ai-dok-test/ai-ploy/releases/download/v0.6.0

# Verify the installer itself before running it — in `curl | bash` mode a
# self-check is impossible, so fetch, verify, then run (public key from the
# release notes):
curl -fsSLO "$REL/install-host.sh" && curl -fsSLO "$REL/install-host.sh.minisig"
minisign -Vm install-host.sh -x install-host.sh.minisig -P <release-public-key>
bash install-host.sh --domain example.com --dns external --release "$REL"
```

The installer verifies every release asset (binary, firewall units, snippets, …)
against a Minisign-signed `SHA256SUMS` manifest before installing anything:
the signature must match a pinned public key, the manifest version must match
the release tag, and every downloaded file must be listed in the manifest and
match its checksum. Rehearse a machine without installing anything:

```bash
bash install-host.sh --verify-only --release "$REL"        # exit 0/1, changes nothing
```

`--binary PATH` installs the local binary unverified (it never passes through
the release channel); side assets fetched from `--release` are still verified
against the signed manifest. Old releases without a signed manifest run only
with both `--allow-unsigned` and `--release-version <tag>` (warning: the
per-file `.sha256` sums then come from the same untrusted channel as the
files). Details: `docs/runbook.md`, "Signed Releases".

Off-host backups (optional, host installer): with `--offhost-target storage:/srv/aiploy/state`
the platform state (database, master key, deploy keys, CA) is mirrored daily to
`<target>/current` and `<target>/previous` (rsync over SSH, verified by SHA-256 manifest);
the restic passphrase stays on the host. `--restic-repo sftp:storage:/srv/aiploy/restic`
puts the beta volume backups on a remote restic repository (credentials in
`/etc/aiploy/restic.env` for S3, root's SSH configuration for SFTP). Details: `docs/runbook.md`.

Agent machine:

```bash
REL=https://github.com/ai-dok-test/ai-ploy/releases/download/v0.6.0

# Verify first (curl | bash cannot self-check), then run:
curl -fsSLO "$REL/install-agent.sh" && curl -fsSLO "$REL/install-agent.sh.minisig"
minisign -Vm install-agent.sh -x install-agent.sh.minisig -P <release-public-key>
bash install-agent.sh \
  --api https://api.example.com \
  --ca-fingerprint sha256:<fingerprint-from-host-installation> \
  --setup-file <setup-file> \
  --release "$REL"
```

The setup file holds the two secrets of one agent (mode 600, `token=` and
`enroll_token=` lines); the dashboard page „Token & mTLS" → „Agent einrichten
(ein Schritt)" mints both at once and shows the file ready to save. The key is
created on the agent machine itself — only the CSR ever leaves it. Without the
file the single secrets also work: `--token-file`, `--enroll-token-file` or
`AIPLOY_TOKEN` / `AIPLOY_ENROLL_TOKEN` (never in argv).

Provider auth (optional): the installer stores the provider key in OpenCode's own
credential store, so agent runs need no exported environment variable. The file has
the format of `opencode auth export` and must be mode 600:

```text
[{"id":"cred_aiploy_opencode","integrationID":"opencode","label":"aiploy","active":true,"value":{"type":"key","key":"<API-KEY>"}}]
```

```bash
# add to the agent one-liner above:
#   --provider-auth auth.json
shred -u auth.json
opencode auth list    # shows the stored account, also in a new shell
```

After that an agent can say, for example: "Create project shop, deploy branch feature/x
to dev and give me the URL" — the tools `aiploy_project_create`,
`aiploy_env_deploy`, `aiploy_deployment_status`, `aiploy_env_logs` do the rest.

For local development without a release:

```bash
scripts/build-release.sh        # creates dist-release/ with binaries + checksums
AIPLOY_BINARY=dist-release/aiployd-amd64 bash install/install-host.sh --domain test-03.lan --dns external
```

## URLs

| Environment | URL | Source |
|---|---|---|
| development | `https://<project>.dev.<domain>` | branch of choice (agent) |
| development of a branch | `https://<project>.dev-<slug>.<domain>` | branch of the environment (agent) |
| preview | `https://<project>.prev.<domain>` | HEAD of `main` (reconciler) |
| beta | `https://<project>.beta.<domain>` | newest `v*-beta.*` tag (reconciler) |
| production | `https://<project>.<domain>` | newest stable tag `^v[0-9]+(\.[0-9]+)*$` (operator promote) |
| CA | `https://ca.<domain>/root.crt` | root CA of the platform |
| API | `https://api.<domain>/v1` | agent API |
| Dashboard | `https://ai-ploy.<domain>` | operator panel (one account) |
| Agent-Cockpit | `https://ai-ploy.<domain>/agent/` | web UI of the agent, embedded in the dashboard (optional) |

Each environment is a docker-compose stack from the repository (`compose.yaml` plus
`aiploy.yaml` for web service, port and health check).

## Dashboard (operator panel)

The hosting host serves an operator panel at `https://ai-ploy.<domain>`
(loopback listener `dashboard_listen`, default `127.0.0.1:8082`, empty = off).
One account; every action runs over the REST API and appears in the audit
log. First login with the **one-time setup code** the installer prints while
no account exists (single use, 24 h); password reset and a fresh code with
`--dashboard-reset` or `aiployd operator setup-code` on the host.

```bash
aiployd operator setup-code --ttl 24h                       # one-time code, shown once
aiployd operator set --user ops --password-file secret.pw   # non-interactive account
aiployd operator revoke-sessions                            # end every session
```

The published release **v0.6.0 contains the agent-UI** (the web UI of the agent as a
container on the hosting host, behind a gate with password + TOTP — optional, the
agent machine stays and keeps working) and, since **v0.5.0**, the dashboard (projects, environments,
production, settings, attached hosts, logs, audit, metrics) and the **phase E
changes**: the dashboard sign-in is password + TOTP (no browser certificate, no
PKCS#12 import — every device needs only the platform root), and an agent is set
up in one step (token + enrollment token together, `aiploy mtls enroll` unchanged
for machines).

**v0.6.0 adds the agent-UI** (plan `docs/plan/agent-ui.md`, ADR 0004): OpenCode +
OMOS run as a container on the hosting host; in v0.6.0 a gate with password +
TOTP stood in front of the web UI (the operator account of the dashboard, with
its own session scope and its own lockout) under its own address
`opencode.<domain>` — **both are gone since 2026-12-25**: the interface hangs
in the dashboard now (ADR 0005). The access of the agent itself stays the
API — token **and** mTLS client certificate, no SSH, no
Docker socket, no host filesystem. The container is hardened (uid 1000, read-only
root filesystem, no capabilities, no host path), published on the loopback only and
reaches the host over exactly one firewall exception
(`10.99.0.0/24 → host:443`). The price of the variant — the machine boundary
between agent and host collapses, a runtime escape is root on the host — is
documented in ADR 0004 and the threat T13 of `docs/spec/06-sicherheit.md`.

**v0.5.0 redraws the dashboard** (spec 07 §3.1, ADR 0003): a dark sidebar in both
themes, cards instead of table rows, an indigo accent, and four interactions that
each keep a working path without JavaScript — a dropdown for the row actions, a
native `<dialog>` for the confirmations (with a `<noscript>` fallback), ARIA tabs
with a server-side `?tab=` deep link, and the flash message as a toast. The stack
is unchanged: Go templates, hand-written CSS, one script file, no framework, no
`npm`, no build step — the release stays one signed binary per architecture.

The panel covers projects and environments (deploy, rollback, secrets, logs,
backups), production (promote a stable tag, rollback, backups), settings with
the guarded switch for TLS/exposure/mTLS (confirmation through the switched
configuration, automatic revert), platform logs, audit with filters and
exports, metrics, and the GitHub App registration (registration over the
manifest flow is pending the spike S-D1 — the form for app id and private key
works). After the host one-liner everything else happens in the browser, in
three steps: install the platform root (`http://ca.<domain>/root.cer`), open
the dashboard and create the account with the one-time setup code the
installer printed, then confirm the TOTP enrollment the first login offers
(password + authenticator code — Bitwarden, KeePassXC and any RFC 6238 app
work; no certificate import on any device, iPhone/iPad included). Further
devices just sign in the same way. Further hosting hosts
are **attached** as independent installations via the host line the installer
prints (`aiploy-host: domain=… api=… fingerprint=… operator=…`); at most 32.
Agents keep working over MCP, CLI and API only — they have no access to
production (403, invisible). Details:
`docs/spec/07-dashboard.md`, runbook section "Dashboard (phase D)".

## Agent-UI (optional)

The web UI of the agent — OpenCode + OMOS — can run as a **container on the
hosting host** and be operated from the browser. Since 2026-12-25 the interface
is **embedded in the dashboard**: it is served under
`https://ai-ploy.<domain>/agent/` and hangs on the session of the operator. The
agent-UI is an *optional add-on*: the existing agent machine stays and keeps
working, and the platform works exactly as before without the container.

| What | Where |
|---|---|
| Web UI | `https://ai-ploy.<domain>/agent/` — embedded in the dashboard, on the session of the operator (password + TOTP, the account of the dashboard) |
| Access of the agent itself | unchanged: `https://api.<domain>/v1` with token **and** mTLS client certificate — no SSH, no Docker socket, no host filesystem |

```bash
# on the hosting host:
curl -fsSL <release-url>/install-agent-ui.sh | sudo bash -s -- \
  --api https://api.example.com \
  --ca-fingerprint sha256:<from-host-installer> \
  --setup-file /root/agent.setup \
  --release <release-url>
```

The installer is **additive and independent** of the host installer: the
agent-UI can be installed later without running `install-host.sh` again, and it
can be removed again without touching the platform. The container is hardened
(uid 1000, read-only root filesystem, no capabilities, no Docker socket, no
host path), is published on the loopback only and reaches the host over
exactly one firewall exception (`10.99.0.0/24 → host:443`). The OpenCode
password never reaches the browser — Caddy injects it.

The installer writes **no start-up key** of `aiployd` any more — the two keys of
the cockpit (`agent_ui_container`, `agent_ui_env_file`) carry their defaults, so an
update of `aiployd` alone never creates a new public hostname. After the installation
`aiployd` and Caddy have to be restarted (the environment of Caddy is read at the
start, a reload does not re-read it). The agent network must also be part of
`mtls_enroll_cidrs`, otherwise the enrollment of the client certificate
inside the container is refused.

The price of the variant is the collapsed machine boundary: the container runs
on the host that holds the CA, the master key, the deploy keys and the
production containers. Details: `docs/plan/agent-ui.md`,
`docs/adr/0004-agent-ui-container.md`, `docs/spec/06-sicherheit.md` (T13),
runbook section "Agent-UI".

**Implemented on 2026-12-25:** the agent interface has moved into the dashboard
(the project page embeds it, the own address and the own gate of the agent-UI are
gone) and the platform hands the agent a short-lived, repository-scoped GitHub
credential instead of the operator staging one by hand. The live check on the host
is still pending. Details: `docs/intent/agent-cockpit.md`,
`docs/spec/08-agent-cockpit.md`, `docs/adr/0005-agent-cockpit-dashboard.md`.

## Security in brief

- Policy validator for compose files (60 malicious cases in the corpus, plus
  a second line of defense via platform override).
- Strict network isolation between stacks and from the host/LAN (firewall rules,
  verified in practice with 26 probes).
- Token rights: beta can only be destroyed by operator; secrets encrypted,
  never returned.
- Own CA for local domains; fingerprint verification on first contact.
- Signed releases: installers verify a Minisign signature over a checksum
  manifest of all assets against pinned public keys; unsigned releases are
  refused (legacy exception: `--allow-unsigned --release-version <tag>`).
- Agents have no SSH/Docker access to the hosting host.
- Offline root CA (phase C): the host holds only a rotatable intermediate;
  the root key never touches it.
- mTLS as a second factor: every agent needs a client certificate bound to
  its token, issued with a one-time enrollment credential.
- Signed releases: both installers verify a Minisign signature over a
  versioned checksum manifest that covers every asset.
- Optional egress allowlist per stack (`egress.allow` in `aiploy.yaml`) and
  volume quotas (`volumes.<key>.size`) that block deployments of an
  environment whose volume is over its quota.
- Dashboard: one operator account, setup only with a one-time code from the
  host, argon2id, lockout, `__Host-` session cookie with CSRF and `Origin`
  check, strict CSP without inline code; the guarded switch limits a wrong
  TLS/exposure/mTLS change to the time until its automatic revert.

Details: `docs/spec/06-sicherheit.md`, `docs/plan/phaseC.md`.

## Documentation

| Document | Content |
|---|---|
| [`docs/intent/ai-ploy.md`](docs/intent/ai-ploy.md) | Confirmed intent and v1 scope |
| [`docs/intent/agent-cockpit.md`](docs/intent/agent-cockpit.md) | Confirmed intent of the agent cockpit |
| [`docs/adr/0001-plattform-basis.md`](docs/adr/0001-plattform-basis.md) | Architecture decision (in-house build instead of Dokploy) |
| [`docs/adr/0005-agent-cockpit-dashboard.md`](docs/adr/0005-agent-cockpit-dashboard.md) | The agent interface moves into the dashboard |
| [`docs/spec/`](docs/spec/) | System, agent API, data model, deployments, installer, security, dashboard, agent cockpit |
| [`docs/plan/umsetzungsplan.md`](docs/plan/umsetzungsplan.md) | Phase plan |
| [`docs/plan/phase0.md`](docs/plan/phase0.md) | Spike results (S1/S1b/S2) |
| [`docs/plan/phase1-fortschritt.md`](docs/plan/phase1-fortschritt.md) | Build progress phases 1–5 with evidence |
| [`docs/plan/verifikation.md`](docs/plan/verifikation.md) | Verification matrix with results |
| [`docs/plan/fehlende-features.md`](docs/plan/fehlende-features.md) | Still missing features and their status (P0–P3) |
| [`docs/plan/phaseC.md`](docs/plan/phaseC.md) | Phase C: hardening, validator in Go, mTLS — spikes, decisions, results |
| [`docs/plan/phaseD.md`](docs/plan/phaseD.md) | Phase D: dashboard, production, settings, attached hosts — spikes, decisions, results |
| [`docs/plan/agent-ui.md`](docs/plan/agent-ui.md) | Agent-UI: OpenCode + OMOS als Container auf dem Hosting-Host (Plan, ADR 0004) |
| [`docs/adr/0002-rootless-docker.md`](docs/adr/0002-rootless-docker.md) | Decision: rootless Docker evaluated, not adopted |
| [`docs/adr/0004-agent-ui-container.md`](docs/adr/0004-agent-ui-container.md) | Decision: the agent-UI as a container on the hosting host (variant A) |
| [`docs/runbook.md`](docs/runbook.md) | Operations: backup, rotation, incident response |
| [`docs/research/`](docs/research/) | Research on Dokploy, alternatives, building blocks, agent machine |

## Development

```bash
go vet ./... && go test ./...
scripts/build-release.sh                              # binaries + checksums + signed-manifest input
bash test/release-verify-drill.sh                     # signed-release drill (needs minisign + Go)
bash spikes/s1-caddy-compose/local-caddy-smoke.sh   # without Docker/root
bun spikes/s2-policy/local-check.js                  # policy corpus local
```

End-to-end scripts for a two-machine setup: `test/e2e/`.
