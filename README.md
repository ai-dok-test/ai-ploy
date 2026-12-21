# ai-ploy — Agent-operable hosting platform for web apps

Self-hosted platform through which AI coding agents (OpenCode + oh-my-opencode-slim)
independently create projects and environments via API, deploy docker-compose stacks,
and receive a working HTTPS URL per environment. Humans do not click along.

Environments: `dev` (agent decides), `preview` (follows `main` via reconciler),
`beta` (follows the newest `v*-beta.*` tag). Production follows later on its own
server — agents never get there.

## Architecture in one sentence

Two machines: agent machine (OpenCode/OMOS/`aiploy` MCP client) and hosting host
(`aiployd` control in Go + SQLite, Docker Compose v2, Caddy with internal CA,
optional dnsmasq). Between them only the HTTPS API — no SSH, no Docker socket.

## Quick start

Hosting host (fresh Debian 13 / Ubuntu 24.04 machine):

```bash
REL=https://github.com/ai-dok-test/ai-ploy/releases/download/v0.2.0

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
REL=https://github.com/ai-dok-test/ai-ploy/releases/download/v0.2.0

# Verify first (curl | bash cannot self-check), then run:
curl -fsSLO "$REL/install-agent.sh" && curl -fsSLO "$REL/install-agent.sh.minisig"
minisign -Vm install-agent.sh -x install-agent.sh.minisig -P <release-public-key>
bash install-agent.sh \
  --api https://api.example.com \
  --ca-fingerprint sha256:<fingerprint-from-host-installation> \
  --token-file <agent-token-file> \
  --release "$REL"
```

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
| CA | `https://ca.<domain>/root.crt` | root CA of the platform |
| API | `https://api.<domain>/v1` | agent API |

Each environment is a docker-compose stack from the repository (`compose.yaml` plus
`aiploy.yaml` for web service, port and health check).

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

Details: `docs/spec/06-sicherheit.md`, `docs/plan/phaseC.md`.

## Documentation

| Document | Content |
|---|---|
| [`docs/intent/ai-ploy.md`](docs/intent/ai-ploy.md) | Confirmed intent and v1 scope |
| [`docs/adr/0001-plattform-basis.md`](docs/adr/0001-plattform-basis.md) | Architecture decision (in-house build instead of Dokploy) |
| [`docs/spec/`](docs/spec/) | System, agent API, data model, deployments, installer, security |
| [`docs/plan/umsetzungsplan.md`](docs/plan/umsetzungsplan.md) | Phase plan |
| [`docs/plan/phase0.md`](docs/plan/phase0.md) | Spike results (S1/S1b/S2) |
| [`docs/plan/phase1-fortschritt.md`](docs/plan/phase1-fortschritt.md) | Build progress phases 1–5 with evidence |
| [`docs/plan/verifikation.md`](docs/plan/verifikation.md) | Verification matrix with results |
| [`docs/plan/fehlende-features.md`](docs/plan/fehlende-features.md) | Still missing features and their status (P0–P3) |
| [`docs/plan/phaseC.md`](docs/plan/phaseC.md) | Phase C: hardening, validator in Go, mTLS — spikes, decisions, results |
| [`docs/adr/0002-rootless-docker.md`](docs/adr/0002-rootless-docker.md) | Decision: rootless Docker evaluated, not adopted |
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
