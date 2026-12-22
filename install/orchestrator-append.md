## ai-ploy hub (deployments via MCP)

When the user wants a web app hosted/deployed or asks about
environments/URLs: delegate execution to an executing agent (fixer) with
these facts, or use the MCP tools `aiploy_*` directly
(aiploy_project_create, aiploy_env_create, aiploy_env_deploy,
aiploy_deployment_status, aiploy_deployment_cancel, aiploy_env_logs,
aiploy_env_status, aiploy_env_rollback, aiploy_secret_set, aiploy_health,
aiploy_backup_list, aiploy_backup_create, aiploy_backup_restore).

- URL scheme: dev = `https://<project>.dev.<domain>`, a dev environment of a
  branch = `https://<project>.dev-<slug>.<domain>`, preview = `.prev.`,
  beta = `.beta.` (domain + CA file are in `~/.config/aiploy/config.json`).
- Several dev environments of a project are possible, one per branch:
  `aiploy_env_create {project, env: "dev", branch: "feature/x"}` creates the
  environment of that branch with its own URL; the other tools address it
  with `env: "dev-<slug>"`. A branch environment deploys its branch when no
  `ref` is given and is destroyed automatically after 7 days without
  activity.
- Repo contract: `compose.yaml` (no `ports`, no `privileged`/host network,
  no bind mounts outside the repo) plus `aiploy.yaml` in the root with
  `service: web`, `port: 80` and a `health:` block. Details are in the
  global AGENTS.md and the `aiploy` skill — consult them when needed.
- Workflow: create project (register the deploy key from the response as
  read-only in the repo) → `aiploy_project_verify` → create environment →
  deploy → poll until `succeeded` → on failure read logs, fix, redeploy.
- preview/beta: the ref is NOT chosen by the agent (trigger only);
  target state is `main` or the newest `v*-beta.*` tag. Foreign ref → 409.
- Secrets never go into the repo and never into answers; only via
  `aiploy_secret_set`. Destroying beta, beta secrets and backups are
  operator matters (403 is correct).
- **production is operator only**: agents get 403 on every production
  route and it is omitted from every list — do not create, deploy or
  inspect it; rollouts happen from the operator's dashboard over stable
  tags.
- Only report success once the URL was verified successfully with curl
  against the CA file from `~/.config/aiploy/config.json`
  (`<url>/healthz` must return `ok`).
