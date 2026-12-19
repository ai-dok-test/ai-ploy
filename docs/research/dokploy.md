# Recherche: Dokploy als Basis (Stand 2026-12-19)

Quellenlage: Installationsskript und Server-Quelltext wurden direkt gelesen (GitHub `Dokploy/dokploy`, Branch `canary`), die API-Doku unter docs.dokploy.com. Markierung: **V** = in offizieller Doku oder im Quelltext gelesen, **U** = ungeprüft oder nur aus Drittquellen.

## Projektstand

- Einzeiler laut README: `curl -sSL https://dokploy.com/install.sh | bash` (**V**, https://github.com/Dokploy/dokploy/blob/canary/README.md).
- Lizenz, Release-Kadenz 2026 und Sicherheitsadvisories wurden in dieser Runde **nicht** geprüft (**U**).

## Installation

- Skript: https://dokploy.com/install.sh, 853 Zeilen POSIX-sh, läuft als `curl … | sh` (**V**).
- Keine interaktiven `read`-Prompts gefunden; das Skript läuft ohne Rückfragen durch (**V**).
- Setzt freie Ports 80, 443 und 3000 voraus und bricht sonst mit einer Fehlermeldung ab (**V**, Zeilen ~447–457).
- **Erzwingt Docker Swarm**: `docker swarm leave --force`, danach `docker swarm init --advertise-addr …`; per `DOCKER_SWARM_INIT_ARGS` und `ENDPOINT_MODE=dnsrr` beeinflussbar (**V**, Zeilen ~494–590).
- Legt das Overlay-Netz `dokploy-network` (attachable) an (**V**, Zeile ~601).
- Startet PostgreSQL 16 als Swarm-Service mit Docker-Secret, den Dokploy-Dienst (Published Port 3000) und Traefik v3.8.0 als Container mit `/etc/dokploy/traefik/traefik.yml` und `dynamic/` (**V**, Zeilen ~618–722).
- Eine systemd-Timer-Unit startet Traefik neu, falls Docker ihn beim Booten nicht gestartet hat (**V**, Zeilen ~382–417).
- Eine explizite Liste unterstützter Debian-/Ubuntu-Versionen enthält das Skript nicht; es folgt dem Codename der Distribution. Ein Kommentar verweist auf Ubuntu 26.04 mit Docker 29.x (**V**).

## Architektur

- Modell: Projekt → Umgebung → Service (Application, Compose, Datenbanken). Umgebungen lassen sich per API anlegen und löschen (`environment.create`, `environment.remove`) (**V**, UI-Code `advanced-environment-selector.tsx`).
- Compose-Stacks werden als Swarm-Stacks ausgerollt (`docker stack deploy --with-registry-auth`) (**V**, Testdatei `build-compose-command.test.ts`). Damit gilt Swarm-Semantik: kein `build:`, keine `depends_on`-Health-Bedingungen, kein `container_name`, `restart` wird ignoriert.
- Netzwerke: Standardmäßig hängt Dokploy jeden Service an das gemeinsame `dokploy-network`. Mit `isolatedDeployment: true` (Default `false`) bekommt der Stack ein eigenes Netz (`suffix` bzw. `appName`) (**V**, `packages/server/src/utils/docker/domain.ts`, `packages/server/src/db/schema/compose.ts`).
- Zertifikate pro Domain: `certificateType` ist `letsencrypt | none | custom`; `custom` verlangt einen `customCertResolver` (**V**, `handle-domain.tsx`, `db/validations/domain.ts`). Traefik kennt als Certificate-Resolver nur ACME; ein „custom"-Resolver ist also ein ACME-Resolver, z. B. gegen eine interne ACME-Stelle. Das ist ein Umweg, keine native Unterstützung einer eigenen lokalen CA.
- Traefik-Umgebung ist im UI editierbar; als Beispiel sind `TRAEFIK_CERTIFICATESRESOLVERS_LETSENCRYPT_ACME_*` inklusive DNS-Challenge-Provider hinterlegt (**V**, `edit-traefik-env.tsx`).
- Domains unterstützen Middlewares (`middlewares`-Array), laut UI-Schema u. a. für Basic-Auth (**V**, Schema; konkrete Middleware-Typen **U**).

## API und Authentifizierung

- REST-Endpunkte unter `https://<domain>/api/<router>.<procedure>`, Authentifizierung über den Header `x-api-key` (**V**, https://docs.dokploy.com/docs/api).
- Die Doku nennt `project.all` als Beispiel. Der Umfang der übrigen Prozeduren (Compose anlegen, deployen, Logs, Status) wurde nicht vollständig geprüft (**U**).
- API-Schlüssel sind an einen Benutzer gebunden: `validateRequest` in `packages/server/src/lib/auth.ts` prüft den Schlüssel über das better-auth-Plugin `@better-auth/api-key`, lädt den Schlüsseldatensatz samt Benutzer, lehnt deaktivierte Benutzer ab und baut daraus eine Sitzung mit `userId`, `apiKeyId` und `ownerId` (**V**, Zeilen ~1016–1114).
- Es gibt ein Berechtigungssystem pro Benutzer. In der UI erscheinen u. a. `service.read`, `domain.read`, `deployment.read`, `backup.read`, `volumeBackup.read`, `environment.create`, `environment.delete`, `member.create` (**V**, `overview.tsx`, `users.tsx`, `advanced-environment-selector.tsx`).
- **Nicht belegt**: ob sich Berechtigungen auf einzelne Umgebungs-Instanzen beziehen (z. B. „darf in `production` nicht deployen") und ob API-Schlüssel-Anfragen dieselben Berechtigungen durchlaufen wie Sitzungen (**U**). Die Definition wurde serverseitig nicht gefunden.
- Die Doku beschreibt, dass Administratoren Benutzern den API-Zugang erst freigeben müssen (**V**).

## Abgleich mit dem Intent (v1)

| Anforderung | Stand | Beleg |
|---|---|---|
| Projekte und Umgebungen per API anlegen | erfüllt | `project.*`, `environment.create` (UI) |
| Compose-Stack deployen | erfüllt, aber als Swarm-Stack | `docker stack deploy` |
| Status und Logs per API | wahrscheinlich erfüllt, Umfang ungeprüft | **U** |
| HTTPS mit eigener lokaler CA | nicht nativ; nur über ACME-Resolver oder Default-Zertifikat | `certificateType` |
| Reconciliation von `main` und Tags ohne Webhooks | nicht vorhanden, müsste gebaut werden | **U** (Auto-Deploy ist webhook-basiert, aus Erinnerung) |
| Netzwerk-Isolation zwischen Stacks | nur per Opt-in (`isolatedDeployment`) | `domain.ts` |
| Ressourcenlimits pro Stack | über Swarm-`deploy.resources`, Defaults müsste ein Gateway setzen | **U** |
| Zugangsschutz für URLs | über Middlewares | Schema |
| Reservierte Namen, TTL, Soft-Delete | nicht vorhanden | – |
| Volume-Backups | vorhanden (`volumeBackup.read`) | UI |
| Health-Check, Rollback | vorhanden, Details ungeprüft | **U** |
| Agents ohne Zugriff auf production | über Benutzerrechte denkbar, Granularität ungeklärt | **U** |

## Was für den Agenten-Betrieb fehlt

1. Eine eigene CA für lokale Domains ohne öffentliche Erreichbarkeit.
2. Ein Reconciler, der `main` und Beta-Tags pollt und Deployments auslöst.
3. Eine stabile, agentenfreundliche API-Schicht mit festen Fehlermeldungen, Namensregeln und Quoten.
4. Isolation und Ressourcenlimits als Standard statt als Opt-in.
5. Ein Installer, der die Agent-Maschine und den Hosting-Host gemeinsam initialisiert.

## Betriebsrisiken

- Swarm ist Pflicht; damit gelten für Agents ungewohnte Compose-Regeln, und viele Compose-Schlüssel werden ignoriert oder abgelehnt.
- Zusätzliche Dienste (PostgreSQL, Redis, Dokploy, Traefik) erhöhen Speicherbedarf, Angriffsfläche und Update-Aufwand.
- Das Verhalten der eigenen API-Schicht hängt von Dokploy-Versionen ab.
