# Specification 01: System Architecture

Reference: `docs/intent/ai-ploy.md`, `docs/adr/0001-plattform-basis.md`

## Overview

Two machines, one boundary between them: the HTTPS API.

```
Agent machine                           Hosting machine
─────────────────                       ─────────────────
OpenCode + OMOS                         aiployd (control, root, systemd)
aiploy (MCP server, stdio)  ──HTTPS──▶  Caddy (systemd, :80/:443, internal CA)
Git, gh, Docker CLI optional            Docker Engine + Compose v2 + BuildKit
                                        dnsmasq (optional, :53)
                                        SQLite, logs, backups under /var/lib/aiploy
```

No SSH, no Docker socket, no host shell access for the agent machine. The hosting host is the only place that starts containers.

A third variant is optional and exists since 2026-12-24: the agent (OpenCode + OMOS) can run **as a container on the hosting host** and be operated from the browser (ADR 0004, `docs/plan/agent-ui.md`). Since 2026-12-25 its interface is embedded in the dashboard under `/agent/` and hangs on the dashboard session (ADR 0005). It does not change the channel between the agent machine and the platform — the access of the agent itself stays the API (token **and** mTLS client certificate) — but it collapses the machine boundary between the agent and the host: the guarantee "no host access" is then no longer **impossible by construction**, but **per configuration** (no Docker socket, no host path, a hardened container, exactly one firewall exception; spec 06 T13).

**Implemented on 2026-12-25:** the address `opencode.<domain>` and the gate in front of it are gone — the interface is served under `/agent/` on the dashboard host and hangs on the dashboard session, and the platform hands the agent a short-lived, repository-scoped GitHub credential (ADR 0005, `docs/spec/08-agent-cockpit.md`, spec 06 T14). The container, its hardening, its network and the single firewall exception stay as they are.

```
Third variant — the agent as a container on the hosting host (optional)

Hosting machine
──────────────────────────────────────────────────────────────────────────────
Caddy :80/:443 ──► ai-ploy.<domain>
                     ├──► dashboard  127.0.0.1:8082   password + TOTP
                     └──► /agent/*   127.0.0.1:4097   OpenCode + OMOS
                        own network 10.99.0.0/24, uid 1000, no Docker socket,
                        no host path, cap_drop ALL, read_only
```

The existing agent machine stays and keeps working; the agent-UI is an add-on that can be installed and removed again without touching the platform.

## Components

### aiployd — control

A Go binary as a systemd service. It is the only component with access to the Docker socket and the state.

Tasks:

- Agent API (REST) with token authentication, permissions, quotas, rate limits and audit log
- Manage projects, environments, deployments (SQLite)
- Check out Git, validate Compose files, generate override, build, start, health check, rollback
- Generate Caddy configuration from the actual state and load it via the admin API
- Reconciler for preview (`main`) and beta (beta tags)
- Store secrets encrypted and inject them as an env file
- Back up the beta volumes with restic
- Cleanup: TTL, image and build cache cleanup, log retention
- Platform health and self-test

### Caddy — reverse proxy and CA

Runs as a systemd service on the host, not in a container.

- Terminates HTTP and HTTPS on :80 and :443.
- Issues certificates from the internal CA (`tls internal`), per host, with automatic renewal.
- Serves the root CA under `ca.<domain>`, via HTTP (without redirect) and via HTTPS.
- Forwards `api.<domain>` to aiployd on `127.0.0.1:8080`.
- Forwards each environment `<project>.<env-short>.<domain>` to the published loopback port of the web service.
- The configuration is generated entirely by aiployd as JSON and loaded via the admin API (Unix socket). There is no manually maintained Caddyfile for environments.

Why on the host and not in a container: the CA key stays outside Docker, Caddy needs no Docker socket, and there is no shared network between stacks.

### Docker Engine, Compose v2, BuildKit

- Rootful Docker in v1. Each environment is a Compose project with its own name `aiploy-<project>-<env>`.
- The web service is the only one published on `127.0.0.1::<port>`. The agent must not publish any ports in its Compose file.
- All other services are reachable only in the project's own network.

### dnsmasq — optional local DNS

Only in `--dns install` mode. Resolves `<domain>` as well as `*.dev`, `*.prev`, `*.beta` to the host IP and recurses only for the local network. In `--dns external` mode the installer outputs the necessary records.

### aiploy — client on the agent machine

A Go binary with two tasks:

- `aiploy mcp`: MCP server over stdio, managed by OpenCode. Exposes the platform as typed tools.
- `aiploy <command>`: CLI for humans and scripts (status, logs, tokens, doctor).

Configuration in `~/.config/aiploy/config.json` (mode 0600): API URL, token, CA fingerprint.

### OpenCode container — agent-UI (optional)

A third variant of the agent, added on 2026-12-24 (ADR 0004): OpenCode + OMOS + the `aiploy` client in one Docker container on the hosting host, published on `127.0.0.1:4097` only and operated from the browser — since 2026-12-25 embedded in the dashboard under `https://ai-ploy.<domain>/agent/` (ADR 0005).

- Own bridge network `10.99.0.0/24` (outside the pinned pool `172.16.0.0/12`), `user: "1000:1000"`, `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges`, limits for processes, memory and CPU; four named volumes (the secrets volume read-only). No Docker socket, no host path, no privileged mode, no host namespaces.
- In front of it the **dashboard** (since 2026-12-25, ADR 0005): the own gate of ADR 0004 (`internal/agentui` — password + TOTP, own session scope, own cookies, own in-memory lockout) is gone, the interface hangs on the session of the dashboard (one operator account, password + TOTP). Caddy injects the Basic header of the OpenCode server from its environment — the browser never sees it.
- The access of the agent itself stays the API (`https://api.<domain>/v1` with token **and** client certificate). The private client key is created inside the container (mTLS enrollment) and never leaves it.
- Exactly one network exception: `10.99.0.0/24 → host:443` (chain `AIPLOY-AGENT`). The LAN, the cloud metadata and foreign container networks stay blocked.
- Two start-up keys name the container and the file with the Basic header: `agent_ui_container` (default `aiploy-agent-ui`) and `agent_ui_env_file` (default `/etc/aiploy/agent-ui.env`). The upstream `127.0.0.1:4097` is a constant of the render, not a setting. The agent-UI is only on when its container runs — an update of `aiployd` alone creates no new public hostname.

## State on the hosting host

| Path | Content |
|---|---|
| `/etc/aiploy/config.yaml` | Domain, modes, version, DNS and TLS settings |
| `/var/lib/aiploy/aiploy.db` | SQLite: projects, environments, deployments, tokens, audit log, secrets (encrypted) |
| `/var/lib/aiploy/master.key` | Key for secrets, mode 0600, root |
| `/var/lib/aiploy/keys/<project>/` | Deploy key per project |
| `/var/lib/aiploy/work/<project>/<env>/` | Git checkout for the next deployment |
| `/var/lib/aiploy/logs/` | Build logs per deployment |
| `/var/lib/aiploy/backups/` | restic repository for beta volumes |
| `/var/lib/caddy/…/pki/authorities/local/` | Root and intermediate keys of the internal CA |

The state is small and can be fully backed up with `aiploy backup-state` (database, master key, CA, deploy keys).

## Data flow of a deployment

1. Agent calls `deploy` (MCP) → `POST /v1/projects/{p}/environments/{e}/deployments`.
2. aiployd checks token, permission, quota, name and ref. For preview and beta the ref is not determined by the agent but taken from the desired state.
3. Fetch: `git fetch` in the environment's checkout, checkout of the ref, record the SHA.
4. Validation: resolve `docker compose config`, check policy, read `aiploy.yaml`.
5. Generate override: resource limits, security requirements, image tags, port, env file.
6. Build: `docker compose build`, log to file, abort with log excerpt on error.
7. Start: `docker compose up -d --remove-orphans`.
8. Health check: HTTP probes against `http://127.0.0.1:<port><health.path>`.
9. Success: environment to `ready`, reload Caddy configuration, return URL.
10. Failure: deployment `failed` with error code and log excerpt. In preview and beta automatic rollback to the last good state; in dev the faulty state remains so that the agent can read logs.

## Central design decisions

| Decision | Rationale | Alternative |
|---|---|---|
| Caddy on the host | CA key outside Docker, no shared network, no Docker socket for the proxy | Caddy in a container, attached to each stack network |
| Rootful Docker in v1 | simple and robust; hardening via policy, no published ports, restrictive container defaults, DOCKER-USER rules | Rootless Docker (spike S3) |
| Go, one binary | no runtime dependency, simple installation and update | TypeScript/Bun |
| SQLite | one file, easy to back up, sufficient for one host | PostgreSQL |
| REST plus MCP server | REST as a stable contract, MCP for typed tools in the agent | CLI only |
| Project-owned networks, loopback ports only | isolation by construction | shared proxy network |
| Caddy configuration from the actual state | self-healing after a crash or restart | incremental route changes |
| Agent-UI as a container on the hosting host (optional, ADR 0004) | no second machine to operate, the browser surface needs the agent's own context; the price is the collapsed machine boundary — "no host access" becomes per configuration (spec 06 T13) | the agent on a second machine (keeps the machine boundary, but another machine to operate); `network_mode: host` (would reach the loopback listeners of the host and the basic auth of the environments) |

## Failure and recovery behavior

- **aiployd restarts:** unfinished deployments are marked as `failed`; aiployd reads the actually published ports from Docker and reloads the Caddy configuration.
- **Docker restarts:** containers start with `restart: unless-stopped`; routes remain valid because a restart of the same container retains the port binding.
- **Caddy fails:** environments are unreachable; aiployd reports it via `/v1/health` and reloads the configuration on the next start.
- **Host reboot:** systemd starts Docker, Caddy, dnsmasq, aiployd in that order.

## Repository layout for the implementation

```
cmd/aiployd/            Control
cmd/aiploy/             Client (MCP server and CLI)
internal/api/           HTTP handlers, authentication, permissions, rate limits
internal/store/         SQLite access and migrations
internal/deploy/        Git, Compose policy, override, build, start, health, rollback
internal/proxy/         Generate and load Caddy JSON
internal/agentcockpit/     The OpenCode server of the agent container, the directories of the projects
internal/reconcile/     Desired-actual reconciliation for preview and beta
internal/secrets/       Encryption and env files
internal/backup/        restic for beta volumes
internal/cleanup/       TTL, image and log cleanup
install/                install-host.sh, install-agent.sh, install-agent-ui.sh
install/agent-ui/       Container assets of the agent-UI (compose, Dockerfile, entrypoint)
test/e2e/               End-to-end tests on fresh VMs
test/security/          Isolation, policy and permission tests
test/compose-corpus/    Malicious Compose files
```
