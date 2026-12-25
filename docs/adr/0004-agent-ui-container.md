# ADR 0004: Agent-UI — the agent as a container on the hosting host (variant A)

- Status: decided (2026-12-24, operator decision in the session of 2026-12-24);
  implemented and **verified live on test-03** (2026-12-24: `test/e2e/agent-ui.sh`
  32/32 — the isolation from inside the container, the gate with password + TOTP,
  the agent working over the API, the firewall exception exactly once; `docs/plan/verifikation.md`
  SEC-19, SEC-20, OPS-17). No release published.
  **Superseded in part by ADR 0005** (2026-12-25, `docs/adr/0005-agent-cockpit-dashboard.md`):
  the address `opencode.<domain>` and the gate in front of it disappear — the interface
  moves into the dashboard. The container, its hardening, its network, the single firewall
  exception and the access channel of the agent (API, token and mTLS) **stay in force**.
- Evidence: `internal/agentui/` (the gate), `internal/proxy/proxy.go` (the site
  block and `VerifyAgentUIRendered`), `internal/config/config.go` (the start-up
  keys), `install/firewall.sh` (chain `AIPLOY-AGENT`), `test/firewall-agent-ui.sh`
  (hermetic), `test/e2e/agent-ui.sh` (live on test-03, 32/32 on 2026-12-24)
- Reference: `docs/plan/agent-ui.md` (the plan), `docs/spec/01-systemarchitektur.md`
  (the third agent variant), `docs/spec/05-installer.md` (the installer),
  `docs/spec/06-sicherheit.md` (T13), `docs/adr/0002-rootless-docker.md` (the
  format of an ADR), `docs/adr/0005-agent-cockpit-dashboard.md` (the amendment),
  `docs/intent/agent-cockpit.md` (the intent of the amendment)

## Context

The platform is two machines with exactly one boundary between them: the HTTPS
API (`docs/spec/01-systemarchitektur.md`). The agent machine runs OpenCode +
OMOS + the `aiploy` MCP client; the hosting host runs `aiployd`, Docker, Caddy
and SQLite. No SSH, no Docker socket, no host shell — the agent machine can
only reach the platform through `https://api.<domain>/v1` with a token and (since
phase C2) a client certificate.

OpenCode also has a **web UI**: a browser surface in which the agent runs
commands in its own environment. That surface is a shell with a browser in
front of it, and it had no place in the architecture until now — the agent
machine is operated by a person, the platform host is not.

Three ways to offer the web UI were examined:

- **A.** The agent (OpenCode + OMOS) runs in a **Docker container on the hosting
  host**; the web UI is served under `https://opencode.<domain>` behind a gate.
- **B.** The same container with `network_mode: host`.
- **C.** The agent stays on a **second machine** (the classic two-machine model).
- **D.** The **web UI alone** runs on a third machine, the agent stays where it
  is.

Variant A was confirmed by the operator on 2026-12-24, together with three
conditions: the gate is **password + TOTP** like the dashboard (phase E), the
access channel of the agent itself **stays the API** (token + mTLS, no SSH, no
Docker socket, no host filesystem), and the agent-UI is an **additional,
optional** variant — the existing agent machine stays and keeps working.

## Criteria

1. The web UI is reachable under a name of the platform (`opencode.<domain>`)
   and behind a gate with password + TOTP; the OpenCode password never reaches
   the browser.
2. The agent itself keeps working over the API only — token **and** mTLS client
   certificate; no SSH, no Docker socket, no host filesystem, no path into the
   platform's own containers.
3. The agent reaches the host only over the one documented exception (TCP 443
   to Caddy), never the LAN, never the cloud metadata, never a foreign
   container network.
4. The existing agent machine keeps working unchanged; the agent-UI is an
   add-on that can be installed and removed again without touching the
   platform.
5. No second machine has to be operated; the installation is additive and
   independent of the host installer.
6. The change is verifiable: hermetic tests (config, proxy, gate, firewall) plus
   a live drill with the negative isolation probes.

## Options

**A. Container on the hosting host — chosen.** OpenCode + OMOS + the `aiploy`
client in one hardened container on the hosting host, in its own bridge network
`10.99.0.0/24`, published on `127.0.0.1:4097` only, behind a gate
(`internal/agentui`) that Caddy asks through `forward_auth` before every request.

**B. Host network mode — rejected.** `network_mode: host` would put the agent
directly into the host's network namespace: it would reach the loopback
listeners of the host (`aiployd` on `127.0.0.1:8080`, the enrollment listener,
the dashboard on `127.0.0.1:8082`) and the loopback ports of the environment
containers — and with them the basic auth of the environments. That would break
the SEC-02 model ("a container does not reach the host") and give the agent the
dashboard, which is not its business. Variant A gets the same reachability
without it: the loopback of the container is not the loopback of the host.

**C. The agent on a second machine — rejected for now.** This is the classic
model and it keeps the machine boundary. It was not chosen because the operator
does not want to operate a second machine for this; the price of that price is
the machine boundary, which the platform gives up deliberately (see below).
Rejected for now, not forever: the container variant can be replaced by a
second machine without changing the access channel of the agent (the API).

**D. The web UI on its own machine — rejected for now.** The browser surface
would be separated from the agent, which would mean moving the agent's working
directory and its credentials to a third machine and exposing the surface
without the agent's context — the same operational cost as C with less benefit.

## Assessment — the price of the collapsed machine boundary

The hosting host holds the CA intermediate, the master key of the secret
storage, the deploy keys, the production containers and the Docker socket.
The agent container now runs **on that machine**. A kernel or runtime escape
from the container therefore means **root on the hosting host** — and with it
the CA, the secrets of every environment and the ability to start containers.

What the platform gives up concretely:

| | agent on a second machine | agent container on the hosting host |
|---|---|---|
| guarantee "no host access" | **impossible by construction** | **per configuration** (no socket, no host path, hardened container, `cap_drop: [ALL]`, uid 1000) |
| reach of a compromise | dev/preview and the agent's repositories | additionally: code execution on the machine that holds CA, master key, deploy keys, production containers and the Docker socket |
| new network channel | — (the machine reaches the API over the LAN anyway) | **exactly one** firewall exception (`10.99.0.0/24 → host:443`) |

The guarantee "no host access" is therefore no longer *impossible by
construction*, but *per configuration*: it rests on the hardening of the
container, on the absence of a Docker socket and of host paths, and on the
firewall. That is the price of variant A, and it is paid knowingly.

Two further limits of the same kind: the container is reachable only through
the gate, and the gate protects the **access**, not the container — whoever is
inside the web UI is inside the agent. And the access channel of the agent
itself stays the API: the container cannot read the platform's databases, it
has neither a token for production nor a role that would let it deploy there
(the role check of the API answers 403).

## Decision

**Option A — the agent runs as a container on the hosting host.** The web UI is
served under `https://opencode.<domain>`; the gate (password + TOTP, own
session scope, own lockout) sits in front of it; the container is hardened,
networked apart and published on the loopback only.

- **Gate.** `internal/agentui`: a password + TOTP sign-in (the operator account
  of the dashboard, but its own `dashboard.Accounts` instance with the scope
  `agentui`), own cookies (`__Host-opencode_session` and friends), own session
  population, own in-memory lockout, CSRF token per form, exact `Origin` check
  against `https://opencode.<domain>`, 10 sign-in attempts per minute and
  source address, session 12 h absolute / 60 min idle. Caddy asks it through
  `forward_auth`: a valid session answers 204, everything else is redirected to
  the sign-in.
- **Caddy.** The block rendered by `aiployd` carries the gate matcher and the
  `forward_auth`; the OpenCode password is injected by Caddy as
  `header_up Authorization "{env.AIPLOY_AGENTUI_BASIC}"` from the
  environment of Caddy — the browser never sees it. The block carries **no**
  `client_auth`: the access is a password and a TOTP code. `aiployd` verifies
  the persisted Caddyfile at start-up (`proxy.VerifyAgentUIRendered`) and
  refuses the start when the block is missing or demands a client certificate.
- **Container.** A Docker Compose service on its own bridge network
  `10.99.0.0/24` (outside the pinned pool `172.16.0.0/12`), published on
  `127.0.0.1:4097` only, `user: "1000:1000"`, `read_only: true`,
  `cap_drop: [ALL]`, `no-new-privileges`, `init`, limits for processes, memory
  and CPU, four named volumes (the secrets volume read-only). No Docker socket,
  no host path, no privileged mode, no host namespaces.
- **Firewall.** Exactly one exception: chain `AIPLOY-AGENT` with the single
  rule `-s 10.99.0.0/24 -p tcp --dport 443 -j ACCEPT`, jumped into
  `AIPLOY-INPUT` after the conntrack and DNS accepts and before the final
  DROP. The chain exists only while the marker file `/etc/aiploy/agent-ui.conf`
  exists and is not empty. `AIPLOY-FWD` stays unchanged: the agent reaches
  neither the LAN nor the cloud metadata nor a foreign container network.
- **Names.** `opencode.<domain>` is a platform host; the project names
  `opencode`, `agent-ui` and `agentui` are reserved, so no project can shadow
  the web UI.

## Consequences

- **The machine boundary of the platform is gone for this component.** The
  agent-UI is the first part of the platform that runs on the machine that
  holds the secrets. Every control that protected the agent machine from the
  host now rests on the configuration of one container (spec 06, T13).
- **The agent machine stays.** Nothing about the existing agent machine
  changes; the agent-UI is an alternative surface, not a replacement. Both can
  exist at the same time.
- **The firewall model gets exactly one exception.** It is documented, singular
  and idempotent; the chain is switched off by removing the marker file.
- **The access of the agent stays the API.** `https://api.<domain>/v1` with
  token **and** client certificate. The private client key is created inside
  the container (mTLS enrollment) and never leaves it.
- **The gate reuses the operator account.** Same password, same TOTP seed (one
  encrypted credential row) — but a separate lockout and a separate session
  scope, so a brute-force attack against `opencode.<domain>` does not lock the
  dashboard account, and a copied cookie value is not a session of the other.
- **The Caddy drop-in carries an `EnvironmentFile` line.**
  `EnvironmentFile=-/etc/aiploy/agent-ui.env` (the leading `-` keeps Caddy
  starting when the file does not exist). The file holds `OPENCODE_PASSWORD` and
  `AIPLOY_AGENTUI_BASIC` (0600 root).
- **Two sources of truth for the port.** `agent_ui_upstream` (default
  `127.0.0.1:4097`) in `aiployd` and the published port in the compose file must
  agree; a mismatch shows up as 502 (runbook, "Agent-UI").
- **The release build carries four more assets** (`install-agent-ui.sh`,
  `agent-ui-compose.yaml`, `agent-ui-Dockerfile`, `agent-ui-entrypoint.sh`).
  They are ordinary release assets: the signed checksum manifest covers them,
  the installer carries its own signature. Nothing is published yet.
- **A future second machine is still possible.** Variant A and variant C differ
  only in where the container runs; the access channel of the agent does not
  change.

## Rules of the operating model

1. **The agent-UI is an optional add-on.** The platform is complete without it;
   an empty `agent_ui_listen` switches the whole feature off (no site, no
   container requirement, no firewall exception).
2. **The existing agent machine stays and keeps working.** The agent-UI is a
   third variant, not a migration.
3. **The gate is password + TOTP.** No browser certificate, no client
   certificate on the site — the access model of the dashboard, deliberately
   (phase E).
4. **No autonomous agent timers.** The agent runs on demand through the web UI;
   no cron job, no reconciler and no scheduled run inside the container. An
   autonomous agent on the hosting host enlarges the attack surface without
   need.
5. **Only `lan` exposure.** The web UI is a shell in the container; it is not
   published to the internet. `public` mode is not offered for it.
6. **The firewall exception is documented and singular.** One chain, one rule,
   one source network, one port — and it disappears with the marker file.
7. **The container's own hygiene is part of the operating model.** `uid 1000`,
   `read_only`, `cap_drop: [ALL]`, no socket, no host path, no privileged mode —
   a change to the compose file that weakens one of these is a change to the
   security model, not a configuration detail.

## Evidence

- `docs/spec/06-sicherheit.md` T13 (the threat and the measures),
  `docs/plan/verifikation.md` SEC-19 (the isolation of the container, the
  negative tests), SEC-20 (the gate) and OPS-17 (the live operation).
- `test/firewall-agent-ui.sh` (hermetic, stubbed `iptables` — the firewall of
  the machine is never touched) and `test/e2e/agent-ui.sh` (the live drill).
- The unit tests of `internal/agentui`, `internal/config` and `internal/proxy`.

## Open points

- The live check on test-03 (the negative isolation probes from inside the
  container, the sign-in with password + TOTP, the route across a restart of
  `aiployd`, the firewall exception exactly once) is **done** (2026-12-24,
  `test/e2e/agent-ui.sh` 32/32; SEC-19, SEC-20 and OPS-17 are green).
- The dashboard card for the agent-UI (plan §10) is **not implemented**; the
  status of the container, the hint to the URL and the password reset of the
  gate access are still operator commands.
  **Superseded on 2026-12-25 (ADR 0005):** the interface is embedded in the
  dashboard under `/agent/` (the page of the project) — the card is the cockpit
  page, the gate is gone.
- Vulnerabilities in OpenCode itself and in Bun/OMOS are not covered by any
  measure of this ADR — they are part of the residual risk of T13.
