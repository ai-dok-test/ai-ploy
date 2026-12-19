# Recherche: PaaS-Alternativen (Stand 2026-12-19)

Markierung: **V** = in offizieller Doku oder im Quelltext gelesen, **U** = ungeprüft oder aus dem Gedächtnis. Geprüft wurde nur, was für die Entscheidung zählt: Einzeiler, Swarm-/Root-Zwang, API und Token-Umfang, Zertifikate für lokale Domains.

## Vergleich

| Kriterium | Dokploy | Coolify | CapRover | Portainer CE | Dokku | Kamal 2 | Eigenbau (Compose + Caddy) |
|---|---|---|---|---|---|---|---|
| Einzeiler | ja, ohne Prompts (**V**) | ja (**V**) | `docker run` (**V**) | `docker run` (**U**) | Bootstrap-Skript (**V**) | nein, Ruby-Gem + SSH (**U**) | eigener Installer |
| Swarm/K8s nötig | Swarm (**V**) | nein (**U**) | nein (**U**) | nein (**U**) | nein (**U**) | nein (**U**) | nein |
| Modell Projekt → Umgebung | ja (**V**) | ja (**U**) | nein, Apps (**U**) | Environments = Docker-Endpunkte (**U**) | nein (**U**) | nein | ja, frei definierbar |
| API | REST + `x-api-key` (**V**) | REST + Sanctum (**V**) | REST, Token (**U**) | REST + JWT (**U**) | keine, SSH/CLI (**U**) | keine, SSH (**U**) | eigene REST-API |
| Token auf dev/preview begrenzbar | Benutzerrechte, Granularität offen (**U**) | `abilities` default `['*']` (**V**) | nein (**U**) | CE: Rollen, keine Stack-Ebene (**U**) | nein | nein | ja, per Design |
| Lokale CA / eigene Zertifikate | nur ACME-Resolver (**V**) | Let's Encrypt (**U**) | Let's Encrypt (**U**) | nein (**U**) | Let's Encrypt, eigene Zertifikate möglich (**U**) | Let's Encrypt (**U**) | Caddy `tls internal` (**V**) |
| Isolation zwischen Stacks | Opt-in (**V**) | unklar (**U**) | unklar (**U**) | nein (**U**) | nein (**U**) | nein (**U**) | per Compose-Projekt |

## Einzelbewertung

**Coolify** — `curl -fsSL https://cdn.coollabs.io/coolify/install.sh | bash` (**V**, README). API-Tokens sind Sanctum-Tokens mit `abilities`, beim Erzeugen default `['*']`, gebunden an ein Team (**V**, `app/Models/User.php`). Ein Read-only-Flag wurde im Token-Modell nicht gefunden. Schwerer Stack (Laravel, PostgreSQL, Redis, Soketi, Traefik), keine lokale CA. Für den Intent: geeignet ohne Agenten-Scoping, ungeeignet für lokale Domains.

**CapRover** — Start als einzelner Container mit eingehängtem Docker-Socket: `docker run -p 80:80 -p 443:443 -p 3000:3000 -v /var/run/docker.sock:/var/run/docker.sock -v /captain:/captain caprover/caprover` (**V**, `caprover-cli`). Kein Umgebungsmodell, keine Token-Begrenzung, keine lokale CA. Für den Intent: ungeeignet.

**Portainer CE** — läuft als Container mit Docker-Socket. Rollen (Admin, Standard) und Teams, aber keine Berechtigungen pro Stack in der Community-Edition; die Business-Edition ist kommerziell. Für den Intent: ungeeignet.

**Dokku** — `wget -NP . https://dokku.com/install/v0.38.31/bootstrap.sh && sudo DOKKU_TAG=v0.38.31 bash bootstrap.sh`, unbeaufsichtigte Installation dokumentiert (**V**, README). Bedienung über SSH und CLI, keine API, kein Umgebungsmodell. Agents bräuchten SSH-Zugriff auf den Host. Für den Intent: ungeeignet.

**Kamal 2** — deployt per SSH direkt auf Hosts mit Docker, kein zentraler Dienst, keine API. Für den Intent: ungeeignet.

**Eigenbau** — Compose v2 als Engine, Caddy als Reverse Proxy mit interner CA, eigene Steuerung. Alle Anforderungen aus dem Intent sind per Design erfüllbar; dafür müssen Deployment, Logs, Status, Health-Checks, Rollback, Secrets, Backups und Aufräumen selbst gebaut werden.

## Fazit

Keine der bestehenden Plattformen erfüllt die beiden Kernanforderungen zusammen: eine für Agents verlässliche, eng begrenzte API und HTTPS mit eigener CA für rein lokale Domains. Die Entscheidung liegt zwischen Dokploy mit eigener API-Schicht und dem Eigenbau; alle anderen Kandidaten fallen aus.
