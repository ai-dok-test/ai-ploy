# ADR 0005: Agent-Cockpit — the agent interface moves into the dashboard

- Status: decided (2026-12-25, operator decision in the interview of 2026-12-25;
  `interview-me`, the restated intent was confirmed with an explicit "yes").
  **Implemented on 2026-12-25** — the contract and its amendments are in
  `docs/spec/08-agent-cockpit.md`; the live check on the host is still pending.
- Evidence: `docs/intent/agent-cockpit.md` (the confirmed intent),
  `docs/spec/08-agent-cockpit.md` (the contract),
  `docs/adr/0004-agent-ui-container.md` (the decision this one amends),
  `docs/spec/06-sicherheit.md` (T13, T14)
- Reference: `docs/plan/agent-ui.md` (the plan of the agent-UI),
  `docs/spec/01-systemarchitektur.md`, `docs/spec/07-dashboard.md`,
  `docs/spec/02-agenten-api.md`

## Context

ADR 0004 put the agent (OpenCode + OMOS) into a hardened container on the hosting host and
served its web interface under `https://opencode.<domain>`, behind a gate with password and
TOTP (`internal/agentui`). The container, its hardening, its network
(`10.99.0.0/24`), its single firewall exception and the published loopback port
(`127.0.0.1:4097`) stay as they are — this ADR does not touch them.

What did not work out was the **place** of that interface and the **shape of the GitHub
coupling**:

1. **The interface was a second surface.** The operator had two places to work: the
   dashboard for the platform (projects, environments, secrets, production) and a separate
   site for the agent. Every decision that spans both — "the agent just tagged `v1.2.0`,
   promote it" — required switching between them.
2. **The GitHub credentials were split in two.** The platform held the powerful credential
   (GitHub App, per-project installation, short-lived installation token, `contents: read`)
   and used it exclusively on the host for the deployment path. The agent held a completely
   separate credential that the operator staged by hand at installation time
   (`--git-ssh-key` or `--git-token`) — static, long-lived, not scoped to a project, not
   rotatable through the platform. The agent could not ask the platform anything about the
   repository it was supposed to work on.

The interview of 2026-12-25 examined where the agent interface belongs and how the GitHub
information reaches the agent. The confirmed intent is in `docs/intent/agent-cockpit.md`.

## Criteria

1. The operator has **one** place for the platform and the agent: the dashboard. A decision
   that spans both is made without switching.
2. The agent interface keeps its **full fidelity**: several sessions at once, the tool
   calls, the spawned subagents, the diffs. The fidelity of OpenCode's own interface, not a
   reduced copy of it.
3. **No credential is handed out by hand any more** — not per project, not per repository,
   not for the agent. The platform mints what the agent needs, on demand, short-lived and
   scoped to one repository.
4. The **environment ladder stays as it is**: ref-driven, resolved by the reconciler on the
   host, with the automatic rollback of preview and beta and the operator's click for
   production. The platform still creates no tags.
5. A session sees **only its project** — enforced by the API, not by the container and not
   by the browser.
6. The **machine boundary and the hardening of ADR 0004 stay**: one container, no Docker
   socket, no host path, `uid 1000`, `cap_drop: [ALL]`, read-only root filesystem, exactly
   one firewall exception. No second container per project.
7. The **access channel of the agent itself stays the API** (token and mTLS client
   certificate, no SSH, no Docker socket, no host filesystem).

## Options

**A. The agent interface embedded in the dashboard — chosen.** The dashboard serves the
OpenCode interface under `/agent/` (Caddy strips the prefix, the browser loads it in an
iframe) and puts a sidebar next to it with the project state, the URL, the running
deployment, the promotion button and the session list. One container, one directory per
project, one `aiploy` MCP per project with its own project-scoped token. The platform mints
the repository-scoped write credential on demand and serves the repository state read-only.

**B. The dashboard and the standalone agent-UI both stay — rejected.** It would keep the
address `opencode.<domain>` and the gate untouched, at the price of exactly the split the
operator wants gone: two surfaces, two session models, and the decision "the agent just
tagged `v1.2.0` — promote it" still needs two tabs. The gate would also have to stay
alive next to the dashboard session — two authentications for one operator on one machine.

**C. A self-built chat interface in the dashboard — rejected.** The dashboard would consume
the OpenCode API and the event stream and render the messages, the tool calls, the subagent
tree and the diffs itself. It would offer full control over the look — and cost weeks of
frontend work that ages with every OpenCode release. The requirement is the fidelity of the
existing interface, not a house style.

**D. The platform as the only source of GitHub facts (read-only API + MCP tools), the
agent interface untouched — rejected.** It solves the coupling without the cockpit, but the
operator keeps switching between the dashboard and the agent site, and the agent still
needs a hand-staged credential to push. It is the right *part* of A (the read-only facts
endpoint is part of the decision) but not a substitute for it.

**E. One container per project — rejected.** The strictest possible isolation of the
sessions: every project gets its own OpenCode, its own volumes, its own token, and the
interface shows only that project's sessions. It multiplies the attack surface, the memory
footprint, the updates and the firewall exceptions of ADR 0004 — for a boundary that the
API already draws more cheaply. The browser interface is a client, not a trust boundary: the
project boundary is enforced by `scopeOK` (`internal/api/api.go`), server-side, regardless
of how many sessions exist.

## Decision

**Option A — the agent interface moves into the dashboard and becomes part of it.**

- **Surface.** The dashboard page of a project (`/hosts/local/projects/{p}/agent`) embeds
  the OpenCode interface in an iframe and puts a sidebar next to it: the state of the
  project, the URL, the running deployment, the stable tag waiting for promotion, the list
  of the sessions of this project. The interface itself is OpenCode's own — several
  sessions at once, the tool calls, the spawned subagents, the diffs.
- **Prefix.** Caddy serves the interface under `/agent/` with `handle_path` (the prefix is
  stripped before the request reaches the container). The OpenCode interface resolves its
  own mount path from `import.meta.url` and its API calls follow the prefix — verified on
  2026-12-25 with OpenCode v2.6.4: 117 requests in a Chrome run, all of them 2xx, no
  errors, the assets with the correct content type. The OpenCode password stays in the
  environment of Caddy and is injected as a header; the browser never sees it.
- **Structure.** One container, one OpenCode server, **one directory per project**
  (`/workspace/<project>/`), each with its own `opencode.json` that defines the `aiploy` MCP
  with its own **project-scoped token** (`environment.AIPLOY_CONFIG` → a separate config
  file). Local MCP servers run once per directory, so the differing environment is what
  separates the projects. A session is bound to its directory through
  `POST /api/session {"location": {"directory": "/workspace/<project>"}}`.
- **GitHub.** The platform resolves the installation of a project by itself (spec 02) and
  mints on demand a **short-lived installation token with `contents: write`**, limited to
  that one repository. The agent commits, pushes and tags with it. A **read-only endpoint**
  delivers the repository state (branches, tags, commits, open pull requests) and stays
  valid when the write credential has expired.
- **Ladder.** Unchanged. The agent tags; the reconciler resolves; the operator promotes
  into production.

## Consequences

- **The own gate of the agent-UI disappears.** `opencode.<domain>`, the `internal/agentui`
  gate (password + TOTP, own session scope `agentui`, own in-memory lockout, own cookies)
  and the `agent_ui_host` route are removed. The embedded interface is protected by the
  **dashboard session**: one operator account, password + TOTP, the session cookie of spec
  07. This is the price of the decision and it is a real one:
  - The **separate session scope is gone.** A cookie of the operator account is now a
    session for the dashboard *and* for the agent interface. The previous isolation — a
    brute-force attack against the agent interface did not lock the dashboard account — is
    given up. The lockout of the dashboard account covers both.
  - The **origin of the interface is `https://ai-ploy.<domain>`**, not a name of its own.
    The CSRF and origin checks of spec 07 apply to the whole site.
  - The **`frame-ancestors 'none'` stays, `frame-src 'self'` comes** — the CSP of spec 07
    gains the frame source for the embedded interface (`default-src 'none'` would block the
    iframe otherwise).
- **Amendment of 2026-12-25 (implemented).** The access to the interface is enforced by
  **Caddy**, not by the OpenCode server: the route `/agent/` carries a `forward_auth` to
  the dashboard, and the dashboard answers at `/__aiploy/agent-auth` with **204** when the
  session of the operator is valid and with a **redirect to the sign-in** otherwise.
  Without a session the interface is not reachable — that is the replacement of the own
  gate of the agent-UI. The session cookie of the dashboard is the credential of the
  operator: it is removed from the request that goes to the container
  (`header_up Cookie "__Host-aiploy_session=…" ""`), and the interface authenticates
  itself with the Basic header that Caddy injects.
- **The address `opencode.<domain>` disappears.** It was a platform host with reserved
  project names (`opencode`, `agent-ui`, `agentui`); those reservations become free again
  (or are kept as a precaution — a decision of the implementation). Existing installations
  of v0.6.0 lose a surface, not data: the sessions and the workspaces live in the volumes
  of the container and are untouched.
- **Amendment of 2026-12-25 (implemented).** The reserved project names `opencode`,
  `agent-ui` and `agentui` **stay reserved** — the decision of the implementation. The
  address is gone, the names are not.
- **The hardening of ADR 0004 and the single firewall exception stay unchanged.** The
  container is still the only agent component, still hardened, still published on the
  loopback only, still reaching the host over exactly one exception. The interface is
  embedded; the container is not multiplied.
- **The GitHub App needs `contents: write`.** The token exchange asks for `contents: read`
  today (`internal/github/github.go`); the write scope must become requestable for the
  agent path. **The app must be installed with that permission on the GitHub side** — a
  precondition the operator fulfils once; without it the agent cannot push and the project
  falls back to the read-only path with an explicit error.
- **Amendment of 2026-12-25 (implemented).** The exchange asks for the scope as a
  parameter now (`ScopedToken`); the deployment path keeps `contents: read`. The write
  credential reaches the git process of the agent through the **credential helper** of the
  container (not through the environment of the MCP server — OpenCode v2.6.4 has no
  per-project environment for the tools of the agent) and lives in the memory of the git
  process. Besides the operator, the **agent token of the project itself** may mint it:
  the helper asks the platform for it when git needs one.
- **The write credential is short-lived and never persistent.** It is minted on demand,
  lives in the memory of the platform and in the environment of the git process, and
  expires with the GitHub installation token (about an hour). It is scoped to one
  repository. The operator rotates nothing.
- **The project boundary moves to the API.** It is enforced by `scopeOK` (`internal/api/`),
  server-side, and not by the container. A session of one project cannot reach the
  platforms of another: the answer is 404.
- **The machine boundary is not weakened further.** The interface is embedded in a page of
  the operator, but the container keeps its place and its hardening: a runtime escape is
  still host root (T13) — this decision adds no new container and no new channel.
- **The platform intent keeps its exception, and gains a second one.** "Humans do not
  click" had one exception (the operator in the dashboard); the operator now also starts
  the agent sessions there. The agents themselves keep working over MCP, CLI and API.

## Superseded in part

ADR 0004 stays in force for the container, the hardening, the network, the firewall
exception and the access channel of the agent. It is superseded in the part that names the
address `opencode.<domain>`, the gate in front of it and the agent-UI as an *additional*
surface next to the dashboard: the interface is now **part of** the dashboard.
