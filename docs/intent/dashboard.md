# Intent: Dashboard — Operable Operator Panel for ai-ploy

Status: confirmed in the interview on 2026-12-22 (`interview-me`; the restated intent was
confirmed with an explicit "yes").

Reference: `docs/intent/ai-ploy.md` (platform intent, 2026-12-19), `docs/plan/phaseD.md`
(plan), `docs/spec/07-dashboard.md` (spec).

## Outcome

An operable operator dashboard under `ai-ploy.<domain>`: see and steer projects with their
environments (dev, preview, beta, production), maintain all values, secrets and the GitHub
connection, roll production out over stable tags and roll it back, attach further hosts and
steer them from the same dashboard, view and export logs and metrics.

## Users

Only the operator, from the LAN, later optionally from the web. The agents keep working over
MCP and API, unchanged.

## Why now

Today every input goes through `curl`, the CLI or a config file. Production needs a human as
the trigger, and per project nothing should have to be set on GitHub any more.

## Success

- After the one-liner everything is done in the dashboard. The first login requires the
  bootstrap code from the installer output; password flags on the one-liner serve the
  automated installation.
- The GitHub App is registered once (on "All repositories"); since then a new project needs
  no step on GitHub.
- A release goes to production by a click from the stable tag (`v*` without suffix) and can
  be rolled back.
- A second host is attached and operated from the same page.
- Logs of every deployment, every environment and of the platform are viewable and
  downloadable as a file.
- Metrics show the usage per environment (CPU, RAM, disk) and per host (disk, utilization)
  plus the deployment history (success, duration, failures), displayed and exportable as
  CSV or JSON.

## Constraints

- Local with the platform's own CA first. ACME and LAN/public are switchable in the
  dashboard, untested, with confirmation and automatic revert. Public means, under the
  current rules, a client certificate in the browser in addition to the password.
- Production runs in the same instance and is protected by roles; agents have no rights
  there.
- GitHub read-only. Register button in the dashboard if GitHub accepts the return to
  `ai-ploy.<domain>`, otherwise entering app id and key.
- Every dashboard action runs over the REST API, so that audit, roles and tests stay in one
  place.

## Not included

Cluster mode (common domain across hosts, load balancing), multiple users, "Sign in with
GitHub" OAuth button, personal access token as GitHub access, write access to GitHub,
Prometheus endpoint and log shipping to external systems, replacement of the one-liner for
the first installation and the root CA.

## Decisions from the interview

| Topic | Decision |
|---|---|
| Reachability | Always `ai-ploy.<domain>`: local domain with own CA now, ACME later. |
| Login | Username and password. The first call accepts the password only with a one-time bootstrap code from the installer output (like the bootstrap tokens today); the one-liner gets `--operator-user` and `--operator-password-file` for non-interactive installations. An open first-run page was rejected: on a LAN host name any device in the LAN could set the password first. |
| GitHub | GitHub App, installed on "All repositories", `contents: read`; the platform resolves the installation per repository (built in C6). Registration from the dashboard over GitHub's manifest flow (not verified whether GitHub returns to a LAN host with its own CA); fallback: entering app id and private key. Goal behind it: configure GitHub once, then never per project. |
| GitHub token | A personal access token was discussed and dropped: a read-only token for private repositories is fine-grained and always expires, so it would have to be entered again. |
| ACME | Switchable in the dashboard, with confirmation and automatic revert when the dashboard no longer answers after the switch. |
| Production | Fourth environment per project in the same instance, protected by roles. Source: newest stable tag `v*` without suffix; the operator rolls it out; rollback to the previous production state. Differs from A1 as planned on 2026-12-20 in the host only: same instance instead of a separate one; the stable tag stays. |
| Further hosts | Attached directly in the first version: each additional host is a complete ai-ploy installation (own one-liner, CA, database); the dashboard attaches it, shows its projects and forwards actions. Not a cluster. |
| Metrics | Usage per environment and per host plus deployment history; export as CSV/JSON; no Prometheus. |
| Logs | Deployment logs, environment logs (container output) and platform logs; view and download as file. |
| Architecture | Every dashboard action goes through the REST API (proposal made in the interview, confirmed with the statement). |

## What this changes in the existing plan

- **A1 (production) and A2 (ACME) are active again**, in changed form: production in the
  same instance with role protection; ACME as a switchable option in the dashboard.
- **Phase D:** the dashboard is built as an operable panel (no longer read-only); metrics
  and logs are built as display and file export. Cluster mode and Prometheus stay out.
- **Platform intent:** "humans do not click" gets one exception — the operator in the
  dashboard.

Still deferred (operator decision of 2026-12-20): A3 (Ubuntu matrix live), B6 (webhook
acceleration).
