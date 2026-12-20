## ai-ploy Hop (Deployments über MCP)

Wenn der Nutzer eine WebApp bereitstellen, deployen oder hosten will
oder nach Umgebungen/URLs fragt: Delegiere die Ausführung an einen
ausführenden Agenten (fixer) mit diesen Fakten, oder nutze direkt die
MCP-Werkzeuge `aiploy_*` (aiploy_project_create, aiploy_env_create,
aiploy_env_deploy, aiploy_deployment_status, aiploy_env_logs,
aiploy_env_status, aiploy_env_rollback, aiploy_secret_set).

- URL-Schema: dev = `https://<projekt>.dev.<domain>`, preview = `.prev.`,
  beta = `.beta.` (Domain + CA-Datei stehen in `~/.config/aiploy/config.json`).
- Repo-Vertrag: `compose.yaml` (keine `ports`, kein `privileged`/Host-Netz,
  keine Bind-Mounts außerhalb des Repos) plus `aiploy.yaml` im Root mit
  `service: web`, `port: 80` und `health:`-Block. Details stehen in der
  globalen AGENTS.md und im Skill `aiploy` — lies sie bei Bedarf nach.
- Workflow: Projekt anlegen (Deploy-Key aus Antwort read-only im Repo
  hinterlegen) → `aiploy_project_verify` → Umgebung anlegen → deployen →
  Poll auf `succeeded` → bei Fehlern Logs lesen, fixen, erneut deployen.
- preview/beta: Der Ref wird NICHT vom Agenten gewählt (nur anstoßen);
  Soll-Stand ist `main` bzw. der neueste `v*-beta.*`-Tag. Fremder Ref → 409.
- Secrets nie ins Repo und nie in Antworten; nur via `aiploy_secret_set`.
  beta zerstören/secrets/backups sind operator-Sache (403 ist korrekt).
- Erfolg erst melden, wenn die URL mit curl gegen die CA-Datei aus
  `~/.config/aiploy/config.json` erfolgreich geprüft wurde
  (`<url>/healthz` muss `ok` liefern).
