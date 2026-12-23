# ai-ploy — Documentation

| Document | Content |
|---|---|
| [`intent/ai-ploy.md`](intent/ai-ploy.md) | Confirmed intent: outcome, users, success, limits, scope of v1 |
| [`adr/0001-plattform-basis.md`](adr/0001-plattform-basis.md) | Architecture decision: in-house build on Docker Compose and Caddy instead of Dokploy |
| [`spec/01-systemarchitektur.md`](spec/01-systemarchitektur.md) | Components, boundaries, data flow, state on the host |
| [`spec/02-agenten-api.md`](spec/02-agenten-api.md) | REST contract, token rights, errors, quotas, MCP tools |
| [`spec/03-datenmodell-und-zustande.md`](spec/03-datenmodell-und-zustande.md) | Entities, state machines, reconciliation, TTL |
| [`spec/04-deployments.md`](spec/04-deployments.md) | Repository contract, policy validator, override, build, health, rollback, network |
| [`spec/05-installer.md`](spec/05-installer.md) | Both one-liners, parameters, steps, trust anchors, DNS records |
| [`spec/06-sicherheit.md`](spec/06-sicherheit.md) | Assets, threats, measures, residual risks |
| [`plan/umsetzungsplan.md`](plan/umsetzungsplan.md) | Phases, spikes, dependencies, exit criteria |
| [`plan/verifikation.md`](plan/verifikation.md) | Evidence for feasibility, security and operations |
| [`plan/fehlende-features.md`](plan/fehlende-features.md) | Plan of still missing features (priorities P0–P3, acceptance criteria) |
| [`plan/phaseC.md`](plan/phaseC.md) | Phase C: hardening, validator in Go, mTLS — spikes, decisions, results |
| [`plan/phaseD.md`](plan/phaseD.md) | Phase D: dashboard, production, settings, attached hosts — spikes, decisions, passes, results (2026-12-22, browser setup 2026-12-23) |
| [`plan/phaseE.md`](plan/phaseE.md) | Phase E (2026-12-23): TOTP instead of the browser PKCS#12, dashboard without `client_auth`, bundled agent setup, certificate default lifetime 8760 h |
| [`plan/dashboard-redesign.md`](plan/dashboard-redesign.md) | Redesign of the dashboard: shadcn-style identity look (dark sidebar, accent, cards), interaction layer (dropdown, dialog, tabs, toast) — five commits, C1 with the overview first |
| [`intent/totp-dashboard.md`](intent/totp-dashboard.md) | Operator decision of 2026-12-23: dashboard sign-in with password + TOTP, mTLS for agents/servers unchanged |
| [`intent/dashboard.md`](intent/dashboard.md) | Confirmed intent of 2026-12-22: operable operator panel under `ai-ploy.<domain>` (interview) |
| [`spec/07-dashboard.md`](spec/07-dashboard.md) | Dashboard and operator API: login, pages, settings and guarded switch, production, logs, metrics, attached hosts (implemented 2026-12-22; manifest registration open, S-D1) |
| [`adr/0002-rootless-docker.md`](adr/0002-rootless-docker.md) | Decision: rootless Docker evaluated, not adopted |
| [`plan/phase0.md`](plan/phase0.md) | Spikes S1, S1b and S2: commands, expected output, logs on failure |
| [`research/dokploy.md`](research/dokploy.md) | Research on Dokploy |
| [`research/paas-alternativen.md`](research/paas-alternativen.md) | Comparison with Coolify, CapRover, Portainer, Dokku, Kamal |
| [`research/bausteine.md`](research/bausteine.md) | Docker, Caddy, PKI, DNS, TLS rules, accompanying components |
| [`research/agent-maschine.md`](research/agent-maschine.md) | OpenCode, OMOS, integration patterns |
