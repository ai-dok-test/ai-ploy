# Recherche: Agent-Maschine, OpenCode und OMOS (Stand 2026-12-19)

Markierung: **V** = in offizieller Doku, im Quelltext oder auf dieser Maschine beobachtet, **U** = ungeprüft oder aus dem Gedächtnis.

## OpenCode

- Auf dieser Maschine: `opencode v2.6.4` unter `/root/.opencode/bin/opencode` (**V**). Node und npm fehlen, Bun 1.4.5 ist vorhanden (**V**). OpenCode läuft also als eigenständiges Binary ohne Node-Laufzeit.
- Offizielles Installationsskript: https://opencode.ai/install (571 Zeilen), erkennt Betriebssystem, Architektur und musl und lädt das passende Binary (**V**, Skript gelesen).
- Eine Umgebungsvariable zum Pinnen der Version wurde im Skript nicht gefunden (**V**, negativer Befund). Die CLI kann laut Hilfe auf eine bestimmte Version aktualisieren: `opencode upgrade` („to the latest or a specific version") (**V**).
- Unterbefehle laut `opencode --help`: `run`, `serve`, `auth`, `mcp` (MCP-Server verwalten), `plugin`, `models`, `session`, `service`, `api`, `acp`, `upgrade`, `uninstall` (**V**).
- `opencode run` ist der nicht-interaktive Modus für eine einzelne Nachricht (**V**, https://opencode.ai/docs/cli).
- Konfiguration: `~/.config/opencode/opencode.json` mit `plugins` und `lsp` (**V**, auf dieser Maschine).

## OMOS (oh-my-opencode-slim)

- Version 3.0.9, MIT, als npm-Paket veröffentlicht; Bin `oh-my-opencode-slim`, verlangt OpenCode ≥ 2.4.3 (**V**, `package.json`).
- Nicht-interaktive Installation: `bunx oh-my-opencode-slim@latest install --no-tui` (**V**, Installationsanleitung im OMOS-Paket unter docs/installation.md). `npx` funktioniert ebenfalls, wenn Bun fehlt.
- Flags: `--preset=<openai|opencode-go>` (Default `openai`), `--dry-run`, `--reset`; vorhandene Konfiguration bleibt ohne `--reset` erhalten (**V**).
- Die Provider-Anmeldung ist ein interaktiver Schritt: `opencode auth login`, `opencode auth list` (**V**). Für eine vollautomatische Initialisierung muss der API-Schlüssel des Providers als Umgebungsvariable bereitgestellt werden; welche Variablen OpenCode je Provider liest, wurde nicht geprüft (**U**).
- Auf dieser Maschine ist das Preset `zglm-minimax` aktiv, mit eigenen Modellketten je Agent (`~/.config/opencode/oh-my-opencode-slim.json`) (**V**). Ein Preset ist also frei wählbar und muss im Installer als Parameter übergeben werden können.

## Integrationsmuster für die Plattform-API

| Muster | Vorteile | Nachteile |
|---|---|---|
| **MCP-Server** (lokal, stdio) | typisierte Werkzeuge, strukturierte Fehler, Token bleibt im Prozess des Servers | zusätzlicher Prozess, Protokollschicht |
| **CLI** im PATH | einfach, skriptbar, leicht testbar | Textausgabe, Agent muss Aufrufe selbst zusammensetzen |
| **Skill mit curl** | kein Code | fehleranfällig, keine Validierung |

Empfehlung: REST-API als Wahrheit, dazu ein MCP-Server als dünner lokaler Wrapper (stdio), den OpenCode verwaltet (`opencode mcp`). Die CLI ist optional. Die genaue Konfigurationssyntax für MCP-Server in `opencode.json` wurde nicht geprüft (**U**); `opencode mcp --help` und die offizielle Doku liefern sie.

## Was eine nicht-interaktive Installation bricht

1. Die Provider-Anmeldung (`opencode auth login`) ist interaktiv; ohne bereitgestellten Schlüssel startet kein Agent.
2. OMOS braucht Bun oder Node für `bunx`/`npx`; OpenCode selbst braucht beides nicht.
3. `--preset` muss angegeben werden, sonst wird das Default-Preset `openai` erzeugt.
4. Bestehende Konfiguration wird ohne `--reset` nicht überschrieben; der Installer muss das prüfen, statt blind zu überschreiben.

## Befund auf dieser Maschine: Explorer-Subagent startet nicht

Die Modellkette des Explorer-Agenten im Preset `zglm-minimax` endet auf `minimax/DeepSeek-Flash`. Dieser Provider existiert in dieser Umgebung nicht; verfügbar sind `minimax-coding-plan/DeepSeek-Flash` und `opencode/deepseek-v4.1-flash-free` (Auskunft über `opencode models`). Jeder Aufruf des Explorer-Subagenten bricht deshalb mit „Model unavailable" ab. Das ist eine Konfigurationsfrage in `~/.config/opencode/oh-my-opencode-slim.json`, keine Eigenschaft des Projekts.
