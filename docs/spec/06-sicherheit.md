# Spezifikation 06: Sicherheit

Bezug: `docs/intent/ai-ploy.md`, `docs/spec/01-systemarchitektur.md`, `docs/spec/04-deployments.md`, `docs/plan/verifikation.md`

## Schutzgüter

| Schutzgut | Warum wichtig |
|---|---|
| Host der Hosting-Maschine (root, Docker-Socket) | wer den Host kontrolliert, kontrolliert alles darauf |
| Schlüssel der internen CA | wer ihn hat, kann Zertifikate für jeden Namen ausstellen, dem die Clients vertrauen |
| Secrets der Umgebungen | Datenbank-Passwörter, API-Schlüssel der Projekte |
| Daten der beta-Umgebungen | einziger Zustand, der sich nicht aus Git wiederherstellen lässt |
| API-Tokens | Zugang der Agents zur Plattform |
| Deploy-Keys | Zugang des Hosts zu den Repositories |
| Quelltext in den Repositories | Eigentum des Betreibers |
| LAN-Clients, die der CA vertrauen | sie verlassen sich auf die Zertifikate des Hosts |

## Vertrauensgrenzen

```
Agent-Maschine (Agent, MCP-Client, Token, Git-Zugang)
      │  Grenze 1: HTTPS-API mit Token
      ▼
aiployd (Rechte, Policy, Validierung)          Caddy (TLS, Routing, CA)
      │  Grenze 2: Docker-Socket, Dateisystem        ▲
      ▼                                              │  Grenze 4: Client ↔ Umgebung
Container einer Umgebung ── Grenze 3: Stack ↔ Stack, Container ↔ Host/LAN
```

Grundsätze:

- **Deny by default.** Policy, Netze und Rechte erlauben nur, was ausdrücklich vorgesehen ist.
- **Der Agent ist für den Host nicht vertrauenswürdig**, für seinen eigenen Code schon. Er darf in seiner Umgebung alles, auf dem Host nichts.
- **Der Host ist root.** Geheimnisse, die auf dem Host liegen, sind für den Host nicht geheim; sie sind nur vor dem Agenten und vor Containern geschützt.
- **Production ist physisch getrennt.** Auf dieser Maschine liegen keine Produktionsgeheimnisse.
- **Je höher die Stufe, desto weniger Rechte.** dev: Agent entscheidet. preview und beta: Soll-Stand kommt aus Git. production: Mensch.

## Bedrohungen und Maßnahmen

### T1: Böswillige Compose-Datei

Szenario: Ein Agent schreibt — absichtlich oder nach einer Prompt-Injection — eine Compose-Datei, die `privileged`, einen Socket-Mount, das Host-Netz oder fremde Volumes verlangt. Auswirkung: Root auf dem Host, Zerstörung oder Auslesen anderer Stacks.

Maßnahmen: Policy-Validator gegen die aufgelöste Konfiguration (`docs/spec/04-deployments.md`); Override setzt gefährliche Felder mit `!reset` zurück; keine veröffentlichten Ports außer dem einen Loopback-Port des Web-Service; keine Host-Namespaces; kein `cap_add`; kein `security_opt`; keine externen Netze oder Volumes; Bind-Mounts nur relativ und nach Symlink-Auflösung innerhalb des Checkouts; Image-Herkunft geprüft; Docker-Standardprofile für seccomp und AppArmor; `no-new-privileges`; `cap_drop: NET_RAW`.

Restrisiko: Schwachstellen im Kernel oder in der Container-Laufzeit, die einen Ausbruch trotz dieser Vorgaben erlauben; Images mit bekannten Schwachstellen.

Nachweis: SEC-01 (Korpus böswilliger Compose-Dateien), SEC-02 (Laufzeitproben aus Containern).

### T2: Missbrauch gültiger API-Rechte

Szenario: Ein Agent mit gültigem Token löscht Projekte, zerstört Umgebungen oder überschreibt Secrets. Auswirkung: Datenverlust in dev und preview, Störung von beta.

Maßnahmen: Token-Umfang (global oder pro Projekt); beta nur durch `operator` zerstörbar, beta-Secrets und Backup-Wiederherstellung ebenfalls; Soft-Delete mit Aufbewahrung der Volumes; Audit-Log für jeden Aufruf; Quoten und Rate-Limits; Secrets werden nie zurückgegeben.

Restrisiko: In dev und preview kann ein Agent mit gültigem Token alles tun, was sein Umfang erlaubt. Ein kompromittiertes Token ist ein vollständiger Verlust von dev und preview. Dagegen: Token widerrufen, Projekt-Scopes vergeben, beta-Backups.

Nachweis: SEC-03 (Rechtematrix), SEC-08 (Geheimnisse).

### T3: Schadcode in Containern

Szenario: Eine App oder eine Abhängigkeit versucht, den Host, das LAN, andere Stacks oder die Cloud-Metadaten zu erreichen. Auswirkung: Ausbruch, Angriff auf LAN-Geräte, Datenabfluss.

Maßnahmen: Jede Umgebung hat ein eigenes Netz; kein gemeinsames Netz; Firewallregeln in `DOCKER-USER` und `INPUT` verwerfen Verkehr von Containern zum Host, ins LAN, in fremde Docker-Netze und nach 169.254.0.0/16; DNS nur zum Resolver der Plattform; IPv6 für Docker aus; Ressourcenlimits und Prozessgrenzen je Service; Log-Rotation; Plattenwächter.

Restrisiko: Internet-Zugriff ist erlaubt, damit Apps externe Dienste nutzen können — Datenabfluss ist damit nicht verhindert. Ein Egress-Filter ist eine spätere Erweiterung.

Nachweis: SEC-02, SEC-05.

### T4: Angriff während des Builds

Szenario: Ein Dockerfile erreicht Host-Dienste, das LAN oder Geheimnisse. Auswirkung: wie T3, dazu Diebstahl von Zugangsdaten.

Maßnahmen: Die Firewallregeln gelten auch für Build-Container; `build.network: host` und `build.extra_hosts` werden abgelehnt; Plattform-Secrets stehen im Build nicht zur Verfügung; Build-Logs sind nur mit Token lesbar; Build-Cache wird regelmäßig geleert.

Restrisiko: Der Build zieht öffentliche Pakete; deren Kompromittierung liegt in der Verantwortung des Agenten und seiner Abhängigkeiten.

Nachweis: SEC-02 (Build-Proben), SEC-01.

### T5: Netzangreifer im LAN

Szenario: Jemand im LAN liest Verkehr mit, greift auf ungeschützte Umgebungen zu oder fälscht DNS-Antworten. Auswirkung: Abgriff von Zugangsdaten, unbefugter Zugriff auf preview und beta.

Maßnahmen: HTTPS mit interner CA für alle Umgebungen und die API; Fingerabdruckprüfung beim ersten Kontakt; Zugangsschutz `token` pro Umgebung (im Modus `public` Pflicht); dnsmasq mit `local-service`, also kein offener Resolver; API nur über HTTPS, Token nie in URLs.

Restrisiko: DNS-Antworten lassen sich im LAN fälschen. Ein Angreifer ohne gültiges Zertifikat erzeugt dann einen Zertifikatsfehler, keinen stillen Zugriff. Wer die CA installiert hat, vertraut dem Host.

Nachweis: SEC-04 (TLS und CA), SEC-06 (Vertrauensanker).

### T6: Kompromittierter Hosting-Host

Szenario: Root-Zugriff auf den Host. Auswirkung: CA-Schlüssel, alle Stacks, alle Secrets, Deploy-Keys.

Maßnahmen: Deploy-Keys sind nur lesend — der Host kann nichts in Repositories schreiben; Secrets sind im Ruhezustand verschlüsselt; Blattzertifikate sind kurzlebig; Audit-Log; `aiploy backup-state` für die Wiederherstellung.

Restrisiko: Eine Host-Kompromittierung ist eine CA-Kompromittierung für die Lebensdauer des Intermediate. Eine spätere Härtung hält den Root-Schlüssel offline und gibt dem Host nur ein Intermediate (Caddy-PKI-Optionen `root` und `intermediate`); damit lässt sich nach einem Vorfall ein neues Intermediate ausstellen, ohne die CA auf allen Clients auszutauschen.

Nachweis: SEC-09 (Wiederherstellung), SEC-04.

### T7: Kompromittierte Agent-Maschine

Szenario: Der Angreifer erhält Token und Git-Zugang. Auswirkung: volle Kontrolle über dev und preview, Zugriff auf die Repositories des Agenten.

Maßnahmen: Token widerrufbar; Projekt-Scopes; beta-Schutz wie in T2; production liegt nicht auf dieser Maschine.

Restrisiko: Der Verlust von dev und preview ist hinzunehmen; er ist aus Git wiederherstellbar.

Nachweis: SEC-03.

### T8: Supply Chain

Szenario: Manipuliertes Installationsskript oder Binary, veränderte Paketquellen. Auswirkung: Root auf einer frischen Maschine.

Maßnahmen: Release-URL mit fester Version; SHA-256-Prüfung aller heruntergeladenen Archive; Docker und Caddy aus offiziellen, GPG-signierten Paketquellen; die Plattform selbst verwendet keine `latest`-Tags; bei `--unattended` automatische Sicherheitsupdates; `--dry-run` zeigt jeden Schritt vorab.

Restrisiko: `curl | bash` bleibt Vertrauen in das GitHub-Konto des Projekts und in den Release-Prozess. Signierte Releases (GPG oder Sigstore) sind eine spätere Ergänzung.

Nachweis: SEC-10 (Prüfsummen und Manipulationsprobe), FEAS-01 (frische Maschinen).

### T9: Ressourcenerschöpfung

Szenario: Ein Stack frisst Speicher, Prozesse oder Platte. Auswirkung: Host und Plattform fallen aus.

Maßnahmen: Speicher-, CPU- und Prozesslimits je Service, Summengrenzen je Stack; Quoten für Projekte und Deployments; Plattenwächter (85 % leeren, 92 % Deployments ablehnen); Log-Rotation; tägliche Bereinigung von Images und Build-Cache.

Restrisiko: Benannte Volumes haben in v1 keine Größenbeschränkung; die Platte kann durch Daten volllaufen. Der Plattenwächter schützt die Plattform, nicht die Daten.

Nachweis: SEC-05.

### T10: Namen und Routing

Szenario: Ein Agent legt ein Projekt namens `ca` oder `api` an und übernimmt Plattform-Routen, oder wählt täuschende Namen. Auswirkung: Phishing, Umleitung von Verkehr.

Maßnahmen: Namensregeln nach RFC 1123, nur Kleinbuchstaben, Ziffern und Bindestrich; reservierte Namen; keine Unicode- oder Punycode-Namen; Plattform-Labels sind für Agenten gesperrt.

Restrisiko: Verwechslung mit fremden Marken ist über Namen wie `github-login` weiterhin möglich; der Betreiber sieht solche Namen im Audit-Log.

Nachweis: SEC-07.

### T11: Geheimnisabfluss über Logs und API

Szenario: Geheimnisse erscheinen in API-Antworten, Build-Logs oder im Audit-Log.

Maßnahmen: Secrets werden nie zurückgegeben; aiployd protokolliert keine Env-Werte; Build-Logs sind nur mit Token lesbar; das Audit-Log enthält keine Geheimnisse; Warnung, wenn ein `build.args`-Schlüssel einem Secret-Namen entspricht.

Restrisiko: Der Agent kann Geheimnisse in seiner App ausgeben; sie erscheinen dann in den Laufzeit-Logs, die er ohnehin lesen darf.

Nachweis: SEC-08.

## Zugangsschutz für Umgebungen

| Modus | Bedeutung |
|---|---|
| `lan` | Nur aus dem LAN erreichbar; jeder im LAN mit installierter CA sieht die Umgebung. Standard im Modus `--exposure lan`. |
| `token` | Zusätzlich Benutzername `aiploy` und ein Passwort pro Umgebung (Basic-Auth in Caddy). Pflicht im Modus `--exposure public`. |

Das Passwort steht dem Agenten über die API zu; es schützt vor unbefugten Dritten, nicht vor dem Agenten. In preview und beta dürfen keine echten Produktionsdaten liegen.

## Was ausdrücklich nicht geschützt wird

- **production.** Sie liegt auf einem anderen Server und ist nicht Teil dieser Plattform.
- **Der Agent vor sich selbst.** In dev und preview darf er seinen eigenen Code und seine eigenen Daten ändern und löschen.
- **Der Host vor dem Betreiber.** root auf dem Host umgeht jede Plattformregel.
- **Clients ohne installierte CA.** Sie sehen Zertifikatsfehler und kommen nicht hinein.

## Härtungsoptionen für später

1. Root-Schlüssel der CA offline, auf dem Host nur ein Intermediate.
2. Rootless Docker, falls Spike S3 es hergibt.
3. Signierte Releases.
4. Egress-Filter für Container.
5. GitHub App statt einzelner Deploy-Keys.
6. mTLS zwischen Agent-Maschine und Host zusätzlich zum Token.
7. Größenbeschränkung für Volumes (XFS-Projektquoten).
