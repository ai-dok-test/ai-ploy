# Intent: Agent-Cockpit — the agent in the dashboard

Status: confirmed in the interview on 2026-12-25 (`interview-me`; the restated intent was
confirmed with an explicit "yes"); **implemented on 2026-12-25**.

Reference: `docs/intent/ai-ploy.md` (platform intent, 2026-12-19), `docs/intent/dashboard.md`
(dashboard intent, 2026-12-22), `docs/adr/0004-agent-ui-container.md` (the agent-UI as a
container), `docs/spec/08-agent-cockpit.md` (spec).

## Outcome

The dashboard becomes the cockpit: the operator creates projects including their GitHub
connection and starts an agent session (chat) per project. The agent works the ladder itself
— commit, push, dev deploy, health check, beta tag, preview, stable tag — and reports live in
the chat. The rollout into production stays a deliberate click by the operator.

## Users

Only the operator, from the browser. The agents keep working over MCP, CLI and API, unchanged.

## Why now

The steering of the agents and the hosting platform are separated today, and the connection
between the agents and the GitHub projects is shallow in one specific way: **the GitHub
credentials live in two worlds that never meet.**

- The platform holds the powerful credential — a GitHub App (app id + RSA private key,
  encrypted) and a per-project installation id. Its installation token is minted in memory,
  is short-lived and is scoped to one repository. It exists **only** for the deployment path
  on the host and never leaves it.
- The agent holds a credential the operator staged by hand when installing the agent-UI: an
  SSH key or a token (`--git-ssh-key` / `--git-token`). It is static, long-lived, not scoped
  to a project, and not rotatable through the platform.

The consequence: the operator still has to distribute credentials per project by hand, the
agent cannot see the repository state (branches, tags, commits, pull requests) through the
platform, and the platform cannot tell the agent anything about the repository it is supposed
to work on. The dashboard is the place where the two belong together.

## Success

- **No credential is handed out by hand any more.** When a project is created in the
  dashboard, the platform resolves its GitHub installation by itself (this already works,
  spec 02 §GitHub App) and mints on demand a **short-lived, repository-scoped write
  credential** for the agent — GitHub App token, `contents: write`, that one repository only.
- **The agent works the ladder itself.** It commits, pushes and tags by itself; the
  reconciler resolves the tags exactly as today. The environment ladder stays
  ref-driven: dev → preview → beta → production.
- **One source of truth for the repository state.** A read-only endpoint delivers branches,
  tags, commits and open pull requests, computed by the platform with its own App token. It
  stays valid when the write credential has expired.
- **A session sees only its project.** The project boundary is enforced by the API
  (`scopeOK` → 404), not by the container and not by the browser.
- **The chat in the dashboard is the real agent UI.** Multiple sessions at once, tool calls,
  spawned subagents, diffs — the fidelity of OpenCode's own web interface, embedded, not
  rebuilt. Next to it the dashboard shows what OpenCode cannot know: the state of the
  project, the URL, the running deployment, the stable tag waiting to be promoted.
- **The operator never distributes a credential again** — not for a project, not for a
  repository, not for the agent.

## Constraints

- **One container, one OpenCode server, one directory per project**
  (`/workspace/<project>/`). Every project directory carries its own `opencode.json` with its
  own `aiploy` MCP server and its own **project-scoped token**
  (`environment.AIPLOY_CONFIG` → a separate config file). Local MCP servers run once per
  directory, so the differing environment is what separates the projects.
- **The web UI is embedded, not rebuilt.** Caddy strips the prefix (`handle_path /agent/*`);
  the OpenCode interface boots underneath it — verified on 2026-12-25 with OpenCode v2.6.4:
  117 requests in a Chrome run, all of them 2xx, no errors. A self-built chat interface
  would cost weeks and would age badly with every OpenCode release.
- **The environment ladder does not change.** The platform still creates no tags; it resolves
  them. The reconciler, the automatic rollback and the automatic promotion of preview and
  beta stay as they are.
- **Production stays operator-only.** The agent tags the stable release; the rollout is a
  click in the dashboard, with the mandatory backup and the rollback path.
- **The GitHub App needs `contents: write`.** The token exchange today asks for
  `contents: read`; the write scope must become requestable, and the app must be installed
  with that permission on the GitHub side — a precondition the operator fulfils once.
- **The own gate of the agent-UI disappears.** `opencode.<domain>` goes away; the embedded
  interface hangs on the dashboard session (one operator account, password + TOTP). This is
  a deliberate shift of the authentication boundary, documented in ADR 0005.

## Not included

Multiple users or roles (there is exactly one operator account) · webhooks and autonomous
background operation (B6 stays open) · a self-built chat interface · a rewrite of the
existing agent machine · GitHub write access beyond one repository of the own project ·
pull request creation by the agent · a container per project.

## Decisions from the interview

| Topic | Decision |
|---|---|
| Cockpit or only API | **Operator cockpit in the dashboard.** The platform as a mere source of GitHub facts was considered and rejected as too little: the operator would keep switching between two surfaces. |
| What the platform hands over | **A short-lived, repository-scoped write credential** (`contents: write`, one repository, minted on demand) **plus a read-only endpoint** for the repository state. Facts alone were rejected: the agent has to push and tag, otherwise the ladder breaks. |
| Who writes to GitHub | **The agent itself**, with the credential the platform mints. The platform does not push for the agent and the agent keeps no long-lived credential. |
| Production | The agent tags the stable release; **the operator promotes**. Rejected: the agent promoting automatically — that would make every `v*` tag a production rollout. |
| Autonomy inside a session | The operator gives the order, **the agent runs the chain itself** and reports the progress live. Rejected: step-by-step confirmation (it would break the chain) and autonomous background operation (its own security class, a later stage). |
| Chat surface | **The real OpenCode interface embedded** (iframe under `/agent/`), next to a dashboard sidebar with the project state, the promotion button and the session list. Rejected: a self-built interface (weeks of work, ages badly) and a mere link (the operator would keep switching tabs). |
| Isolation of the sessions | **One container, the interface filters per project.** The boundary that counts is enforced by the API (`scopeOK` → 404). Rejected: one container per project (it would multiply the attack surface and the firewall exceptions of ADR 0004) — the browser interface is a client, not a trust boundary. |
| Fate of `opencode.<domain>` | **It goes away.** The interface lives embedded in the dashboard; the own gate goes with it and the dashboard session takes over the authentication. |

## What this changes in the existing plan

- **ADR 0004** is superseded in the part that names `opencode.<domain>` and the gate. The
  container, its hardening, its network and the single firewall exception stay as they are;
  the surface moves into the dashboard. ADR 0005 records the decision and the price.
- **The platform intent** ("humans do not click") keeps its one exception — the operator in
  the dashboard — and gains a second one: the operator starts the agent sessions there too.
- **The GitHub App** moves from `contents: read` to a write scope for the agent path. The
  read-only path (deploy) keeps `contents: read`.
- **Spec 02** gains the endpoints for the repository facts and the write credential; the
  deployment path stays untouched.
