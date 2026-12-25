# Specification 06: Security

Reference: `docs/intent/ai-ploy.md`, `docs/spec/01-systemarchitektur.md`, `docs/spec/04-deployments.md`, `docs/plan/verifikation.md`

## Assets

| Asset | Why important |
|---|---|
| Host of the hosting machine (root, Docker socket) | whoever controls the host controls everything on it |
| Key of the internal CA | whoever has it can issue certificates for any name the clients trust |
| Secrets of the environments | database passwords, API keys of the projects |
| Data of the beta environments | the only state that cannot be restored from Git |
| Dashboard account and its sessions | password and cookies control the platform (T12) |
| API tokens | agents' access to the platform |
| Deploy keys | host's access to the repositories |
| Source code in the repositories | operator's property |
| LAN clients that trust the CA | they rely on the host's certificates |

## Trust Boundaries

```
Agent machine (agent, MCP client, token, Git access)
      │  Boundary 1: HTTPS API with token
      ▼
aiployd (permissions, policy, validation)          Caddy (TLS, routing, CA)
      │  Boundary 2: Docker socket, filesystem        ▲
      ▼                                              │  Boundary 4: client ↔ environment
Container of an environment ── Boundary 3: stack ↔ stack, container ↔ host/LAN
```

Principles:

- **Deny by default.** Policy, networks and permissions allow only what is explicitly intended.
- **The agent is not trusted for the host**, but is trusted for its own code. It may do anything in its environment, nothing on the host.
- **The host is root.** Secrets on the host are not secret from the host; they are protected only from the agent and from containers.
- **Production runs on the same instance since Phase D** (fourth environment): the separation is by roles, not by machine — agents have no access (403, invisible), the operator rolls out and rolls back from the dashboard. A hosting host that holds operator tokens of attached hosts weakens this separation (T12).
- **The higher the stage, the fewer the permissions.** dev: agent decides. preview and beta: desired state comes from Git. production: human.

## Threats and Measures

### T1: Malicious Compose File

Scenario: An agent writes — intentionally or after a prompt injection — a compose file requesting `privileged`, a socket mount, the host network or foreign volumes. Impact: root on the host, destruction or exfiltration of other stacks.

Measures: policy validator against the resolved configuration (`docs/spec/04-deployments.md`); override resets dangerous fields with `!reset`; no published ports except the one loopback port of the web service; no host namespaces; no `cap_add`; no `security_opt`; no external networks or volumes; bind mounts relative only and within the checkout after symlink resolution; image origin checked; Docker default profiles for seccomp and AppArmor; `no-new-privileges`; `cap_drop: NET_RAW`.

Residual risk: vulnerabilities in the kernel or container runtime that allow an escape despite these rules; images with known vulnerabilities.

Evidence: SEC-01 (corpus of malicious compose files), SEC-02 (runtime probes from containers).

### T2: Misuse of Valid API Permissions

Scenario: An agent with a valid token deletes projects, destroys environments or overwrites secrets. Impact: data loss in dev and preview, disruption of beta.

Measures: token scope (global or per project); beta destroyable only by `operator`, likewise beta secrets and backup restore; soft delete with volume retention; audit log for every call; quotas and rate limits; secrets are never returned.

Residual risk: in dev and preview, an agent with a valid token can do everything its scope allows. A compromised token is a complete loss of dev and preview. Countermeasures: revoke token, grant project scopes, beta backups.

Evidence: SEC-03 (permission matrix), SEC-08 (secrets).

### T3: Malicious Code in Containers

Scenario: An app or dependency attempts to reach the host, the LAN, other stacks or cloud metadata. Impact: escape, attack on LAN devices, data exfiltration.

Measures: each environment has its own network; no shared network; firewall rules in `DOCKER-USER` and `INPUT` drop traffic from containers to the host, into the LAN, into foreign Docker networks and to 169.254.0.0/16; DNS only to the platform's resolver; IPv6 off for Docker (the installer
enforces `ipv6: false` in `daemon.json`, like `live-restore`); resource limits and process limits per service; log rotation; disk guard.

The firewall script is **fail-closed**: the resolver is validated as an IPv4 literal before it reaches `iptables` (an unusable value — an IPv6 resolver on an IPv6-preferring host, a hostname, a CIDR — is reported and the DNS exception is skipped, the protection rules are applied anyway); the optional DNS rules never abort the script; and a trap on the exit guarantees the final DROP in `AIPLOY-INPUT` and the DROPs of the protected ranges in `AIPLOY-FWD`, so a chain can never stay empty while the jumps in `INPUT`/`DOCKER-USER` point at it. The installer writes only a validated resolver into `/etc/aiploy/firewall.env` (a stale file is removed) and aborts when the firewall unit fails — the operator must not get a "done" with an unprotected container network.

Residual risk: internet access is allowed so apps can use external services — data exfiltration is therefore not prevented. Since phase C3 a stack can opt into an egress allowlist (`egress.allow` in `aiploy.yaml`): entries that overlap the protected ranges (the firewall's `LAN_NETS`) are rejected with `egress_rule_protected` and protected-range resolutions are dropped from the sets, so an agent cannot switch off the isolation of LAN, cloud metadata and foreign stacks — except through the explicit, audited platform opt-in `egress_allow_private`. Rules that become undeterminable (git failure, corrupted manifest) stay in place and raise `egress.rules_unknown` instead of silently unfiltering. `AIPLOY_EGRESS=false` removes the environment rules once; the default isolation always applies. DNS tunneling through the platform resolver and the unfiltered build phase remain.

Evidence: SEC-02, SEC-05.

### T4: Attack During the Build

Scenario: A Dockerfile reaches host services, the LAN or secrets. Impact: as T3, plus theft of credentials.

Measures: firewall rules also apply to build containers; `build.network: host` and `build.extra_hosts` are rejected; platform secrets are not available in the build; build logs are readable only with a token; build cache is cleared regularly.

Residual risk: the build pulls public packages; their compromise is the responsibility of the agent and its dependencies.

Evidence: SEC-02 (build probes), SEC-01.

### T5: Network Attacker in the LAN

Scenario: Someone in the LAN eavesdrops on traffic, accesses unprotected environments or spoofs DNS responses. Impact: interception of credentials, unauthorized access to preview and beta.

Measures: HTTPS with internal CA for all environments and the API; fingerprint check on first contact; `token` access protection per environment (mandatory in `public` mode); dnsmasq with `local-service`, i.e. no open resolver; API over HTTPS only, token never in URLs.

Residual risk: DNS responses can be spoofed in the LAN. An attacker without a valid certificate then produces a certificate error, not silent access. Anyone who has installed the CA trusts the host.

Evidence: SEC-04 (TLS and CA), SEC-06 (trust anchor).

### T6: Compromised Hosting Host

Scenario: Root access to the host. Impact: CA key, all stacks, all secrets, deploy keys.

Measures: deploy keys are read-only — the host cannot write to repositories; secrets are encrypted at rest; leaf certificates are short-lived; audit log; `aiploy backup-state` for recovery.

Residual risk: a host compromise is a CA compromise for the lifetime of the intermediate. Later hardening keeps the root key offline and gives the host only an intermediate (Caddy PKI options `root` and `intermediate`); after an incident this allows issuing a new intermediate without replacing the CA on all clients.

Evidence: SEC-09 (recovery), SEC-04.

### T7: Compromised Agent Machine

Scenario: The attacker obtains token and Git access. Impact: full control over dev and preview, access to the agent's repositories.

Measures: token revocable; project scopes; beta protection as in T2; production is operator only (403, invisible for agents, spec 07 §4.3).

Residual risk: the loss of dev and preview is acceptable; it can be restored from Git.

Evidence: SEC-03.

### T8: Supply Chain

Scenario: Tampered installation script or binary, modified package sources. Impact: root on a fresh machine.

Measures: release URL with fixed version; SHA-256 verification of all downloaded archives; Docker and Caddy from official, GPG-signed package sources; the platform itself uses no `latest` tags; with `--unattended` automatic security updates; `--dry-run` shows every step in advance.

Residual risk: `curl | bash` remains trust in the project's GitHub account and in the release process. Signed releases (GPG or Sigstore) are a later addition.

Evidence: SEC-10 (checksums and tampering test), FEAS-01 (fresh machines).

### T9: Resource Exhaustion

Scenario: A stack consumes memory, processes or disk. Impact: host and platform go down.

Measures: memory, CPU and process limits per service, aggregate limits per stack; quotas for projects and deployments; disk guard (85% clear, 92% reject deployments); log rotation; daily cleanup of images and build cache.

Residual risk: named volumes have no size limit in v1; the disk can fill up with data. The disk guard protects the platform, not the data.

Evidence: SEC-05.

### T10: Names and Routing

Scenario: An agent creates a project named `ca` or `api` and takes over platform routes, or chooses deceptive names. Impact: phishing, traffic redirection.

Measures: naming rules per RFC 1123, lowercase letters, digits and hyphen only; reserved names; no Unicode or Punycode names; platform labels are locked for agents.

Residual risk: confusion with foreign brands remains possible via names like `github-login`; the operator sees such names in the audit log.

Evidence: SEC-07.

### T11: Secret Leakage via Logs and API

Scenario: Secrets appear in API responses, build logs or the audit log.

Measures: secrets are never returned; aiployd does not log env values; build logs are readable only with a token; the audit log contains no secrets; warning when a `build.args` key matches a secret name.

Residual risk: the agent can print secrets in its app; they then appear in the runtime logs, which it is allowed to read anyway.

Evidence: SEC-08.

### T12: Dashboard (Phase D)

Scenario: an attacker in the LAN reaches `ai-ploy.<domain>`, guesses the password, steals a session cookie, forges a state-changing request or misuses an attached host.

Measures (spec 07, §7.1 and §7.2): exactly one operator account; first setup and password reset only with a one-time setup code from the host (`aiployd operator setup-code`; the installer prints it while no account exists); argon2id (64 MiB) behind a concurrency gate with a dummy verification for unknown usernames; **TOTP as second factor (phase E, RFC 6238; seed encrypted at rest, replay guard, shown once at enrollment; a setup-code reset clears it — the recovery path)**; lockout 5 failures in 15 minutes and at most 10 login attempts per source address per minute (TOTP attempts count); the dashboard site carries no `client_auth` (the in-process dispatch is exempt from the certificate binding; the API site keeps mTLS for agents and servers); session cookie `__Host-aiploy_session` (only its SHA-256 stored) with 12 h absolute and 60 min idle timeout; CSRF token per session plus an exact `Origin` check on every state-changing request; strict CSP without inline code (`default-src 'none'; …; connect-src 'self'`), `X-Frame-Options: DENY`, `Referrer-Policy: same-origin`, `nosniff`, `Cache-Control: no-store`; the dashboard acts only through the REST API (in-process dispatch for the local host, marked in the request context so it cannot be triggered over HTTP; attached hosts over HTTPS with pinned root, fixed targets and a path allowlist); downloads are audited; `dashboard_listen` is loopback-only; every dashboard action runs under the dedicated operator token `dashboard` — revoking it stops every dashboard action until a new setup.

Residual risks (accepted, spec 07 §7.3): on a LAN host password + TOTP protect the platform; if both factors live in the same password manager they stand and fall together; this host holds operator tokens of every attached host (a compromise of it is a compromise of all attached hosts); the lockout counters live in memory and reset with the daemon; ACME and public operation are untested until there is a real domain.

Evidence: SEC-17 (password, CSRF, CSP, dispatch), OPS-09 (login, sessions).

### T13: Agent Container on the Hosting Host (Agent-UI)

Scenario: an attacker wins the web UI session (password + TOTP compromised) or a prompt injection makes the agent execute arbitrary commands in the container. The container runs on the same machine as production, the CA intermediate, the master key of the secret storage, the deploy keys and the Docker socket.

Measures (ADR 0004, plan `docs/plan/agent-ui.md` §3.2): the hardening list of the container — no Docker socket, no host path (`/var/lib/aiploy`, `/etc/aiploy`, `/var/run/caddy`, host `/proc` and `/sys`), no `privileged`, no `cap_add`, no host namespaces, `user: "1000:1000"` (not root), `cap_drop: [ALL]`, `no-new-privileges`, `read_only: true` with tmpfs for `/tmp` and the cache, limits for processes (512), memory (4g) and CPU (2.0), json-file log rotation, four named volumes with the secrets volume read-only; **exactly one** firewall exception (chain `AIPLOY-AGENT` with the single rule `-s 10.99.0.0/24 -p tcp --dport 443 -j ACCEPT`, existing only while the marker file `/etc/aiploy/agent-ui.conf` exists) — the LAN, the cloud metadata and foreign container networks stay blocked (`AIPLOY-FWD` unchanged); the **TOTP gate** in front of the web UI (password + TOTP, argon2id with 64 MiB and a dummy verification for unknown names, rate limit of 10 sign-in attempts per minute and source address, CSRF token per form, exact `Origin` check against `https://<agent_ui_host>`, strict CSP, `X-Frame-Options: DENY`, `nosniff`, `Cache-Control: no-store`, session 12 h absolute / 60 min idle with only the SHA-256 in the database, no `client_auth` on the site); the **separate session scope** (`agentui`, store migration v11) — a cookie of one scope is no session of the other, also not when its value is copied; the **own in-memory lockout** — a brute-force attack against the gate never locks the dashboard account; the **audit rows** `agent_ui.login`, `agent_ui.login_failed`, `agent_ui.totp_failed` and `agent_ui.logout` for every sign-in attempt; and no access to production: the role check in the API answers 403, the agent token sees no production environment.

Residual risk: a kernel or runtime escape from the container is **root on the hosting host** — exactly the machine boundary variant A gives up (ADR 0004). The guarantee "no host access" is no longer impossible by construction, but per configuration. Not covered: vulnerabilities in OpenCode itself (the web UI agent executes arbitrary commands) and in Bun/OMOS. The gate protects the access, not the container: whoever is inside the web UI is inside the agent.

Evidence: SEC-19 (the isolation of the agent container, the negative tests from inside the container), SEC-20 (the gate: password + TOTP, session scope, origin/CSRF, rate limit, own lockout, the forward_auth answers 204/302), OPS-17 (the live operation of the agent-UI).

**Amendment of 2026-12-25.** The **gate of ADR 0004 is gone** (T14): the interface hangs on the session of the dashboard, and the separate session scope, the own lockout and the own audit rows of the gate are gone with it. The measures above stay as they are written for the container and its hardening; the authentication of the interface is now the one of the dashboard (password + TOTP, one account).

### T14: Agent Interface Embedded in the Dashboard (Agent-Cockpit)

Status: **implemented on 2026-12-25** (ADR 0005, `docs/spec/08-agent-cockpit.md`). The live check on the host is pending.

Scenario: the agent interface is embedded in the dashboard under `/agent/` and hangs on the **dashboard session**; the agent itself receives a short-lived, repository-scoped **write credential** for GitHub.

Measures (ADR 0005, spec 08): the container and its hardening stay exactly as in T13 — one container, no Docker socket, no host path, `uid 1000`, `cap_drop: [ALL]`, read-only root filesystem, published on the loopback only, exactly one firewall exception. The embedding adds no container and no channel; the OpenCode password stays in the environment of Caddy and is injected as a header. The project boundary is enforced by the **API** (`scopeOK` → 404), not by the container and not by the browser: the MCP server of a project directory runs with its own project-scoped token, and a session is bound to its directory (`POST /api/session` with `location.directory`). The write credential is an installation token of the App with `contents: write` for **one** repository, minted on demand, held in memory only, never written to the database, never in argv, in a readable file or in a log; it reaches the agent only through the environment of the git process. The dashboard CSP gains `frame-src 'self'` (the interface is embedded) while `frame-ancestors 'none'` stays (the dashboard is not embedded). Every minting is audited (`github_credential.mint`), never the token.

Residual risk: the **separate session scope and the own lockout of the gate are gone** — the interface inherits the session of the operator account, so a brute-force attack against it counts against the lockout of that account and a session of the dashboard is a session of the interface. The browser interface shows the sessions of all projects (it is filtered in the sidebar, not in the interface itself); the boundary that counts is the API. The App needs the wider permission `contents: write` for the agent path (the deploy path keeps `contents: read`) — the platform cannot widen it, the operator installs the App with it. The container keeps the machine-boundary price of T13: a runtime escape is host root.

**Amendment of 2026-12-25 (implemented).** The measures above stay as they are written; the implementation adds the following.

- The access to the embedded interface is enforced by **Caddy**, not by the OpenCode server: the route `/agent/` carries a `forward_auth` to the dashboard, and the dashboard answers at `/__aiploy/agent-auth` with **204** when the session of the operator is valid and with a **redirect to the sign-in** otherwise. Without a session the interface is not reachable — that is the replacement of the own gate of the agent-UI (ADR 0005). The measure is the session of the dashboard, not a gate of its own.
- The **session cookie of the dashboard** is the credential of the operator: it is removed from the request that goes to the container (`header_up Cookie "__Host-aiploy_session=…" ""`). The container is a third-party process and must not receive it; the interface authenticates itself with the Basic header that Caddy injects.
- The **write credential** reaches the git process of the agent through the **credential helper** of the container, not through `GIT_CONFIG_*` in the environment of the MCP server: OpenCode v2.6.4 has no per-project environment for the processes of the tools of the agent, so the helper is the only way that reaches the git process. The helper is registered globally in the container (git reads `$HOME/.config/git/config` — a volume of the container) and asks the platform for a short-lived credential on demand. The credential itself never stands in an argument list, never in a file and never in a log line — it lives in the memory of the git process.
- Besides the operator, the **agent token of the project itself** may mint the credential (spec 08 §4.2): the helper asks the platform for it when git needs one — the agent has to be able to push and to tag. The credential reaches no other repository.
- The platform reads the Basic header of the OpenCode server from the **same environment file of Caddy** (`/etc/aiploy/agent-ui.env`, 0600, root) for its own loopback calls — the session list, the creation of a session, the reload of the locations. The password never reaches the browser and never reaches a log line; the file stays the single source of truth.
- The **client certificate of the project** is enrolled **inside the container** when mTLS is on: the private key is created there and never leaves it. The paths of the pair stand in the `aiploy.json` of the project.
- The **installer** warns about the flags `--git-ssh-key` and `--git-token` and offers no replacement; the global MCP registration of the container is gone (a session without a project scope must not have a token); the container has a new volume for the git configuration. The two start-up keys `agent_ui_container` and `agent_ui_env_file` replace the three old ones, and `aiployd` refuses the start when the route `/agent/` is missing from the rendered configuration.

Evidence: **open** — the live check on the host is pending: the drill of the embedded interface under the prefix, the session binding per directory, the project scope of the token, the write credential against a real repository. The rows stay open until the drill runs on a host.

## Access Protection for Environments

| Mode | Meaning |
|---|---|
| `lan` | Reachable only from the LAN; anyone in the LAN with the CA installed sees the environment. Default in `--exposure lan` mode. |
| `token` | Additionally username `aiploy` and a password per environment (basic auth in Caddy). Mandatory in `--exposure public` mode. |

The password is available to the agent via the API; it protects against unauthorized third parties, not against the agent. No real production data may reside in preview and beta.

## What Is Explicitly Not Protected

- **production.** It ran on another server in the original plan; since Phase D it is the fourth environment on the same instance (operator only, agents excluded) — its isolation from agents rests on the role checks of spec 07 §4.3, not on a machine boundary.
- **The agent from itself.** In dev and preview it may modify and delete its own code and its own data.
- **The host from the operator.** root on the host bypasses every platform rule, including the dashboard account and the operator password.
- **The host from the agent-UI.** The container of the agent runs on the hosting host (ADR 0004, T13). "No host access" is not impossible by construction any more, but per configuration — no Docker socket, no host path, `cap_drop: [ALL]`, `read_only`, uid 1000 — and a kernel or runtime escape from the container is host root. Neither the container itself nor the agent running in it is protected against a prompt injection.
- **Clients without an installed CA.** They see certificate errors and cannot get in.

## Hardening Options for Later

Implemented in Phase C (`docs/plan/phaseC.md`, results in `docs/plan/verifikation.md`):

- **Offline root key, intermediate on the host** (C1): the host holds the root certificate and a rotatable intermediate; the root key never touches it.
- **Signed releases** (C2): Minisign signature over a versioned checksum manifest covering all assets, verified by both installers.
- **Egress filter for containers** (C3): opt-in allowlist per environment (`egress.allow`).
- **mTLS in addition to the token** (M): a certificate bound to one token, enrollment with a one-time operator-minted credential, renewal with certificate and token. Default lifetime 8760 h (phase E; was 168 h).
- **TOTP instead of the browser PKCS#12** (E): dashboard sign-in is password + TOTP (RFC 6238); the browser-certificate endpoints, the enroll page and `export-p12` are removed; existing browser certificates and the `browser` token stay in the database and can be revoked by hand (runbook).
- **Size limits for volumes** (C4): measurement-based quotas that block new deployments and raise an alarm.
- **GitHub App instead of individual deploy keys** (C6): installation tokens for HTTPS remotes; the live check against a real App is pending the operator step.
- **Private registry credentials and build secrets** (C7): operator-only, encrypted, never returned; values never reach env file, resolved configuration, logs, image or API.

Still open:

1. Rootless Docker — evaluated in ADR 0002, decision: not now.
2. A hard filesystem cap for volumes (XFS project quotas).
3. Client-CA rotation without re-enrollment of every agent.
