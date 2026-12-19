# Spezifikation 04: Deployments

Bezug: `docs/spec/01-systemarchitektur.md`, `docs/spec/03-datenmodell-und-zustande.md`

## Vertrag zwischen Repository und Plattform

Das Repository des Projekts enthält:

- `compose.yaml` (oder der Pfad aus `compose_path`) mit allen Services der Umgebung.
- `aiploy.yaml` im Wurzelverzeichnis mit den Angaben, die die Plattform nicht aus der Compose-Datei ableiten kann.
- Dockerfiles für Services mit `build:`.

`aiploy.yaml`:

```yaml
version: 1
service: web              # Service, der HTTP-Verkehr annimmt
port: 8080                # Container-Port dieses Service
health:
  path: /healthz          # Standard: /
  interval: 5s
  timeout: 3s
  retries: 12
  start_period: 20s
beta_tag_pattern: "v*-beta.*"   # optional, Standard wie angegeben
environments:             # optionale Überschreibungen je Umgebung
  beta:
    health:
      start_period: 60s
```

Regeln: `service` muss in der aufgelösten Compose-Datei existieren, `port` liegt zwischen 1 und 65535, `path` beginnt mit `/`. Fehlt die Datei oder ist sie ungültig, endet das Deployment mit `invalid_manifest`.

## Ablauf eines Deployments

1. **Fetch.** Im Checkout-Verzeichnis der Umgebung `git fetch` mit dem Deploy-Key des Projekts, Checkout des Refs, SHA festhalten. Der Checkout wird vor jedem Deployment auf den Stand des Refs gebracht; Änderungen des Agenten am Host sind nicht vorgesehen.
2. **Auflösen.** `docker compose -f <compose> config --format json` mit der Env-Datei der Umgebung. Das Ergebnis ist die Wahrheit über Services, Images, Volumes, Netze und Schlüssel — YAML-Anker, `extends`, `include` und Interpolation sind darin bereits aufgelöst.
3. **Prüfen.** Der Policy-Validator läuft gegen das aufgelöste Ergebnis (Regeln unten). Bei Verstoß: Abbruch mit `policy_violation` und einer Liste aus Service, Regel und Wert.
4. **Override erzeugen.** Siehe unten.
5. **Build.** `docker compose … build --progress=plain`; das Log geht in `/var/lib/aiploy/logs/<deployment>.build.log`. Fehler → `build_failed` mit den letzten 50 Zeilen.
6. **Start.** `docker compose … up -d --remove-orphans --wait --wait-timeout 120`. Fehler → `start_failed`.
7. **Port lesen.** `docker compose … port <service> <port>` liefert den veröffentlichten Loopback-Port.
8. **Health-Check.** HTTP-Proben gegen `http://127.0.0.1:<port><health.path>` mit `Host: <umgebungs-host>`. Status unter 400 gilt als gesund. Nach `start_period` beginnen, dann `retries` Versuche im Abstand `interval`, insgesamt höchstens 5 Minuten.
9. **Abschluss.** Bei Erfolg: Umgebung `ready`, Caddy-Konfiguration neu laden, URL liefern. Bei Fehlschlag: `health_check_failed` mit Anzahl der Versuche, letztem Status, gekürztem Antwortkörper und den letzten 50 Laufzeit-Logzeilen.

## Policy-Validator

Der Validator prüft das aufgelöste Compose-Ergebnis. Er ist die wichtigste Sicherheitsgrenze zwischen Agent und Host: Eine Compose-Datei, die `privileged` oder einen Socket-Mount verlangt, wäre sonst Root-Zugriff auf den Host.

| Regel | Entscheidung | Grund |
|---|---|---|
| `privileged: true` | ablehnen | Root auf dem Host |
| `network_mode` (jeder Wert) | ablehnen | `host` umgeht die Isolation, `container:`/`service:` ist unnötig |
| `pid`, `ipc`, `userns_mode`, `cgroup` mit Wert `host` | ablehnen | Ausbruch aus dem Container |
| `devices`, `device_cgroup_rules`, `volumes_from` | ablehnen | Zugriff auf Host-Geräte und fremde Container |
| `cap_add` (jeder Wert) | ablehnen | zusätzliche Linux-Capabilities |
| `security_opt` (jeder Wert) | ablehnen | könnte seccomp oder AppArmor abschalten |
| `sysctls`, `extra_hosts`, `links` | ablehnen | Kernel- und Namensmanipulation |
| `ulimits` außer `nofile` | ablehnen | sonst lassen sich Prozessgrenzen aushebeln |
| `ports` | ablehnen | die Plattform veröffentlicht genau einen Port |
| `oom_kill_disable`, `oom_score_adj`, `mem_swappiness` | ablehnen | Schutz des Hosts vor Speichererschöpfung |
| Volumes vom Typ `bind` | nur relativ, nach Auflösung innerhalb des Checkouts | kein Zugriff auf Host-Pfade |
| Volumes mit `external: true` oder `driver_opts` | ablehnen | Zugriff auf fremde Stacks oder Host-Geräte |
| Netze mit `external: true`, `driver_opts`, eigener `subnet` | ablehnen | Verbindung zu fremden Stacks, vorhersagbare Adressen |
| `build.network: host`, `build.extra_hosts` | ablehnen | Host-Zugriff während des Builds |
| `build.context` außerhalb des Repositories | ablehnen | kein Zugriff auf Host-Pfade |
| `env_file`, `configs` außerhalb des Repositories | ablehnen | kein Zugriff auf Host-Dateien |
| Image von `localhost`, `127.0.0.1`, `host.docker.internal` oder einer privaten IP | ablehnen | kein Zugriff auf Dienste des Hosts |
| Labels mit Präfix `aiploy.` oder `com.docker.compose.` | ablehnen | gehören der Plattform |
| `deploy.replicas` über 3 je Service, über 6 je Stack | ablehnen | Ressourcengrenze |
| `deploy.placement`, `deploy.mode: global` | ablehnen | Ein-Host-Betrieb |
| `shm_size` über 256 MB | ablehnen | Ressourcengrenze |
| mehr als 10 Services, Compose-Datei über 1 MB | ablehnen | Ressourcengrenze |
| `expose`, `depends_on`, `healthcheck`, `command`, `entrypoint`, `environment`, `read_only`, `user`, `working_dir`, `init`, `tmpfs`, `cap_drop` | erlauben | unkritisch |

Zusätzlich zur Prüfung setzt der Override gefährliche Felder hart zurück: `privileged`, `network_mode`, `sysctls` per `!reset null`, `devices`, `cap_add`, `extra_hosts` per `!reset []`, die Felder mit gültigen Ersatzwerten (`ports`, `security_opt`) per `!override`. Der Validator ist die erste, der Override die zweite Verteidigungslinie. (Befund aus Spike S2: `!reset` mit Wert löscht den Schlüssel, statt ihn zu ersetzen; `!override` ersetzt Listen statt zu mergen.)

Zusätzlich zum aufgelösten Ergebnis scannt der Validator die Rohdateien des Agenten (inklusive per `include`/`extends` eingebundener Dateien) auf Schlüssel, die `docker compose config` verwirft: `env_file` außerhalb des Repositories und `mem_swappiness`. Compose v5 lässt beide aus der Ausgabe fallen, liest `env_file` zur Laufzeit aber weiterhin von der Platte — ohne den Roh-Scan wäre das eine Lücke.

Der Validator läuft mit Zeitlimit (30 Sekunden) und ohne Netzwerkzugriff. Verstöße werden mit Klartext gemeldet, damit der Agent die Datei selbst korrigieren kann.

## Override

Die Plattform erzeugt je Deployment eine zweite Compose-Datei, die der Agent nie sieht:

```yaml
name: aiploy-shop-preview
services:
  web:
    image: aiploy-shop-preview-web:9c1e2ab
    ports: ["127.0.0.1::8080"]
    labels:
      aiploy.project: shop
      aiploy.env: preview
      aiploy.deployment: dep_7f3
    restart: unless-stopped
    security_opt: ["no-new-privileges:true"]
    cap_drop: ["NET_RAW"]
    mem_limit: 1g
    cpus: 1.0
    pids_limit: 256
    logging: { driver: json-file, options: { max-size: "10m", max-file: "3" } }
    dns: ["10.0.0.10"]
    environment:
      AIPLOY_PROJECT: shop
      AIPLOY_ENV: preview
      AIPLOY_URL: https://shop.prev.example.com
      AIPLOY_COMMIT: 9c1e2ab
      AIPLOY_DEPLOYMENT_ID: dep_7f3
  db:
    image: postgres@sha256:…
    restart: unless-stopped
    security_opt: ["no-new-privileges:true"]
    cap_drop: ["NET_RAW"]
    mem_limit: 1g
    cpus: 1.0
    pids_limit: 256
    logging: { driver: json-file, options: { max-size: "10m", max-file: "3" } }
    dns: ["10.0.0.10"]
```

Regeln:

- **Image-Referenzen.** Services mit `build:` erhalten `image: aiploy-<project>-<env>-<service>:<sha>`. Services ohne `build:` werden beim ersten Deployment auf ihren Digest aufgelöst und gepinnt; die Referenz wird gespeichert. So braucht ein Rollback keinen Build und kein erneutes Ziehen.
- **Ressourcenlimits.** Je Service: `mem_limit` = Minimum aus Wunsch des Agenten (`deploy.resources.limits.memory`) und 4 GB, Standard 1 GB; `cpus` = Minimum aus Wunsch und 4, Standard 1; `pids_limit` Standard 256, höchstens 1024. Die Summe je Stack darf 6 GB und 4 CPUs nicht überschreiten, sonst `policy_violation`.
- **Sicherheit.** `no-new-privileges`, `cap_drop: [NET_RAW]`, dazu die Docker-Standardprofile für seccomp und AppArmor.
- **Logging.** `json-file` mit 10 MB × 3 Dateien je Container.
- **DNS.** Der Resolver der Plattform (Host-IP bei mitinstalliertem dnsmasq, sonst der externe DNS-Server), damit Apps lokale Domains auflösen können.
- **Ports.** Nur der Web-Service, nur auf `127.0.0.1`, zufälliger Host-Port.

## Secrets

Secrets werden als Env-Datei `/var/lib/aiploy/work/<project>/<env>/.aiploy.env` (Modus 0600) bereitgestellt und mit `--env-file` an Compose übergeben. Der Agent referenziert sie in seiner Compose-Datei mit `${NAME}`:

```yaml
services:
  db:
    image: postgres:16
    environment:
      POSTGRES_PASSWORD: ${POSTGRES_PASSWORD}
  web:
    build: .
    environment:
      DATABASE_URL: postgres://app:${POSTGRES_PASSWORD}@db:5432/app
```

Nach `up` wird die Datei gelöscht. Die Werte stehen weiterhin in der Container-Konfiguration und sind für jeden mit Docker-Socket-Zugriff sichtbar — das ist auf dem Host nur root und aiployd.

Plattform-Secrets stehen in v1 nur zur Laufzeit zur Verfügung, nicht im Build. Geheimnisse in `build.args` sind ein Fehler des Agenten; die Plattform warnt, wenn ein `build.args`-Schlüssel dem Namen eines Secrets entspricht.

## Netzwerk

- Jede Umgebung hat ihr eigenes Compose-Netz `aiploy-<project>-<env>_default`. Es gibt kein gemeinsames Netz zwischen Umgebungen.
- Der Web-Service wird auf `127.0.0.1` veröffentlicht; Caddy leitet dorthin weiter. Andere Services sind von außen nicht erreichbar.
- **Host-Firewall** (vom Installer gesetzt, in `DOCKER-USER` und `INPUT`):
  - Container dürfen den Host nicht erreichen (`INPUT` aus den Docker-Subnetzen verwerfen), ausgenommen DNS auf Port 53 zum Resolver der Plattform.
  - Container dürfen das LAN nicht erreichen (`DOCKER-USER`: Ziel 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16 verwerfen).
  - Container dürfen andere Docker-Netze nicht erreichen.
  - Internet-Zugriff bleibt erlaubt, damit Apps externe Dienste nutzen können.
- IPv6 wird für Docker deaktiviert, solange keine eigenen Regeln dafür bestehen.

## Rollback

Jedes erfolgreiche Deployment speichert seine Image-Referenzen. Ein Rollback erzeugt ein neues Deployment mit `source=rollback`:

- Override mit den gespeicherten Referenzen und `pull_policy: never`.
- `docker compose up -d --remove-orphans` ohne Build.
- Health-Check wie gewohnt.

Die letzten 5 erfolgreichen Image-Stände je Service und Umgebung werden aufbewahrt. In `preview` und `beta` löst ein fehlgeschlagenes Deployment automatisch einen Rollback aus; in `dev` entscheidet der Agent.

## Logs

- **Build:** Datei je Deployment, 30 Tage oder die letzten 50 Deployments je Umgebung.
- **Laufzeit:** `docker compose logs --no-color --timestamps --tail N [service]`, Standard 200 Zeilen, höchstens 5000.
- Die API kürzt lange Ausgaben und meldet `truncated: true`.

## Backups der beta-Volumes

- Zeitplan: täglich um 03:00 Uhr, zusätzlich manuell durch `operator`.
- Je benanntem Volume der beta-Umgebung: `docker run --rm -v <volume>:/data:ro <alpine> tar -czf - -C /data .` in `restic backup --stdin`.
- Repository: lokal `/var/lib/aiploy/backups`, optional S3 oder SFTP; Passphrase aus dem Installer.
- Aufbewahrung: 7 tägliche und 4 wöchentliche Snapshots.
- Wiederherstellung: Umgebung `restoring`, Stack stoppen, Snapshot in das Volume entpacken, Stack starten, Health-Check. Nur `operator`.

## Bekannte Grenzen in v1

- Kein Blue-Green: ein Deployment ersetzt die Container in place, mit kurzer Unterbrechung.
- Keine Build-Secrets aus der Plattform.
- Kein automatischer Neustart bei Absturz des Health-Checks zur Laufzeit; `restart: unless-stopped` und der Reconciler decken die häufigsten Fälle ab.
- Private Container-Registries mit Zugangsdaten sind nicht vorgesehen.
