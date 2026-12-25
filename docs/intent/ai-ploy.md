# Intent: ai-ploy — Agent-operable hosting platform for WebApps

Status: confirmed in the interview on 2026-12-19

Open: The architecture decision (Dokploy, Dokploy + additional software, or custom build) is deliberately not part of this document.

## Outcome

A self-hosted hosting platform through which AI coding agents independently create projects and environments via API, deploy docker-compose stacks, read status and errors, and receive a working HTTPS URL per environment. v1 covers development, preview, and beta.

## Users

You as operator and reviewer. The agents are the operators; humans do not click.
One exception since 2026-12-22: the operator works in the dashboard (`intent/dashboard.md`) — projects, environments, credentials, production, hosts. **The exception is real since Phase D (implemented 2026-12-22):** the dashboard runs under `ai-ploy.<domain>` with one operator account.
A second exception since 2026-12-25 (**implemented on 2026-12-25**): the operator also starts and steers the agent sessions from the dashboard (`intent/agent-cockpit.md`).

## Why now

Agents now write entire projects, but the last mile is missing: deploy, get a URL, see errors. (Assumption from the interview, not corrected by the user.)

## Success

Installed on two fresh Debian/Ubuntu machines via a one-liner:

1. Agent creates a project and environment.
2. Agent deploys a Compose stack and receives an HTTPS URL under which the app runs healthily.
3. Agent can read status and errors.
4. A commit to `main` lands in preview, a beta tag in beta.

## Boundaries

- Two one-liners (`curl -fsSL <url> | bash`) without a prior Git clone: one for the agent machine (OpenCode + OMOS), one for the hosting machine (Docker, reverse proxy, control plane, optionally DNS and CA).
- Non-interactive mode for fully automated initialization of fresh machines.
- Domain selectable in the installer: local domain with internal or external DNS, or a real domain. Own CA, downloadable under `ca.<domain>`.
- Agents reach the hosting machine only via the API: no SSH, no Docker socket.
- Every environment is a docker-compose stack maintained by the agent in the repo.

## Not included (v1)

- production (later, on its own server; **since Phase D (2026-12-22) implemented for the same instance** with role protection — `intent/dashboard.md`, spec 07)
- Dashboard for humans (added on 2026-12-22 as an operable operator panel — **implemented with Phase D**; `intent/dashboard.md`)
- Multiple users
- Webhooks
- Cluster and scaling
- Backup of project data except for beta volumes

## Environments

| Environment | URL | Source | Who decides |
|---|---|---|---|
| development | `<project>.dev.<domain>` | Branch of the agent's choice | Agent |
| preview | `<project>.prev.<domain>` | HEAD of `main` | Reconciliation, agent only triggers |
| beta | `<project>.beta.<domain>` | newest tag `v*-beta.*` | Reconciliation, agent only triggers |
| production (since Phase D, 2026-12-22) | `<project>.<domain>` | newest stable tag | Human |

Ladder: dev → preview → beta → production. The higher the stage, the less the agent may decide.

## Scope of v1

- Health check as part of the deploy; build logs remain retrievable after the deploy
- Rollback to the last good state (images tagged with commit SHA)
- Secrets per environment, neither in the repo nor in logs
- Resource limits per stack and disk protection (image and build cache cleanup)
- Network isolation between stacks
- Access protection: with a local domain reachable only on the LAN; real domain with public IP only with protection. No real production data in preview.
- Cleanup: `destroy` plus TTL for orphaned dev and preview environments
- Reserved project names (e.g. `ca`, `api`)
- Volume backups for beta

## Decisions

- GitHub is the source for code, branches, and tags; the hosting host reads via read-only deploy key or — since phase C6 — via a GitHub App installation token (`contents: read`). **Since 2026-12-25 (implemented on 2026-12-25):** the agent receives a short-lived, repository-scoped write credential (`contents: write`, one repository) from the platform instead of a hand-staged token, and the repository state is served read-only by the platform (`intent/agent-cockpit.md`).
- preview and beta run via reconciliation (polling): the hosting host compares the desired state (HEAD of `main` or newest beta tag) with the actual state and deploys on drift. The agent may trigger "check now" but may not determine what runs there.
- dev is triggered explicitly by the agent, with the branch of its choice. v1 has one dev environment per project (last call wins); per-branch environments with TTL are a later extension.
- Channels are defined via tag patterns, not via the GitHub release object. Which beta tag is the newest is decided by the date, not by Semver sorting.
- Volume backups in v1 for beta; not for dev and preview.
