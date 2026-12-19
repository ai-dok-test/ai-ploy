# Intent: ai-ploy — Agenten-bedienbare Hosting-Plattform für WebApps

Status: bestätigt im Interview am 2026-12-19

Offen: Die Architekturentscheidung (Dokploy, Dokploy + Zusatzsoftware oder Eigenbau) ist bewusst nicht Teil dieses Dokuments.

## Ergebnis

Eine selbstgehostete Hosting-Plattform, über die KI-Coding-Agents per API eigenständig Projekte und Umgebungen anlegen, docker-compose-Stacks deployen, Status und Fehler auslesen und pro Umgebung eine funktionierende HTTPS-URL bekommen. v1 deckt development, preview und beta ab.

## Nutzer

Du als Betreiber und Reviewer. Die Agents sind die Bediener; Menschen klicken nicht mit.

## Warum jetzt

Agents schreiben inzwischen ganze Projekte, aber die letzte Meile fehlt: deployen, URL bekommen, Fehler sehen. (Annahme aus dem Interview, vom Nutzer nicht korrigiert.)

## Erfolg

Auf zwei frischen Debian/Ubuntu-Maschinen per Einzeiler installiert:

1. Agent legt Projekt und Umgebung an.
2. Agent deployt einen Compose-Stack und bekommt eine HTTPS-URL, unter der die App gesund läuft.
3. Agent kann Status und Fehler auslesen.
4. Ein Commit auf `main` landet in preview, ein Beta-Tag in beta.

## Grenzen

- Zwei Einzeiler (`curl -fsSL <url> | bash`) ohne vorherigen Git-Clone: einer für die Agent-Maschine (OpenCode + OMOS), einer für die Hosting-Maschine (Docker, Reverse Proxy, Steuerung, optional DNS und CA).
- Nicht-interaktiver Modus für die vollautomatische Initialisierung frischer Maschinen.
- Domain im Installer wählbar: lokale Domain mit eigenem oder externem DNS, oder echte Domain. Eigene CA, unter `ca.<domain>` herunterladbar.
- Agents kommen nur über die API an die Hosting-Maschine: kein SSH, kein Docker-Socket.
- Jede Umgebung ist ein docker-compose-Stack, den der Agent im Repo pflegt.

## Nicht drin (v1)

- production (später, auf eigenem Server)
- Dashboard für Menschen
- mehrere Nutzer
- Webhooks
- Cluster und Skalierung
- Backup von Projektdaten außer für beta-Volumes

## Umgebungen

| Umgebung | URL | Quelle | Wer entscheidet |
|---|---|---|---|
| development | `<project>.dev.<domain>` | Branch nach Wahl des Agenten | Agent |
| preview | `<project>.prev.<domain>` | HEAD von `main` | Reconciliation, Agent stößt nur an |
| beta | `<project>.beta.<domain>` | neuester Tag `v*-beta.*` | Reconciliation, Agent stößt nur an |
| production (später) | `<project>.<domain>` | neuester stabiler Tag | Mensch |

Leiter: dev → preview → beta → production. Je höher die Stufe, desto weniger darf der Agent entscheiden.

## Umfang von v1

- Health-Check als Teil des Deploys; Build-Logs bleiben nach dem Deploy abrufbar
- Rollback auf den letzten guten Stand (Images mit Commit-SHA getaggt)
- Secrets pro Umgebung, weder im Repo noch in Logs
- Ressourcenlimits pro Stack und Disk-Schutz (Image- und Build-Cache-Bereinigung)
- Netzwerk-Isolation zwischen Stacks
- Zugangsschutz: bei lokaler Domain nur im LAN erreichbar; echte Domain mit öffentlicher IP nur mit Schutz. Keine echten Produktionsdaten in preview.
- Aufräumen: `destroy` plus TTL für verwaiste dev- und preview-Umgebungen
- Reservierte Projektnamen (z. B. `ca`, `api`)
- Volume-Backups für beta

## Entscheidungen

- GitHub ist die Quelle für Code, Branches und Tags; der Hosting-Host liest per read-only Deploy-Key.
- preview und beta laufen per Reconciliation (Polling): Der Hosting-Host vergleicht den Soll-Stand (HEAD von `main` bzw. neuester Beta-Tag) mit dem Ist-Stand und deployt bei Abweichung. Der Agent darf „jetzt prüfen" auslösen, aber nicht bestimmen, was dort läuft.
- dev stößt der Agent explizit an, mit dem Branch seiner Wahl. v1 hat eine dev-Umgebung pro Projekt (letzter Aufruf gewinnt); per-Branch-Umgebungen mit TTL sind eine spätere Erweiterung.
- Kanäle werden über Tag-Pattern definiert, nicht über das GitHub-Release-Objekt. Welcher Beta-Tag der neueste ist, entscheidet das Datum, nicht die Semver-Sortierung.
- Volume-Backups in v1 für beta; für dev und preview nicht.
