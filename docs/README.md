# ai-ploy — Dokumentation

| Dokument | Inhalt |
|---|---|
| [`intent/ai-ploy.md`](intent/ai-ploy.md) | Bestätigter Intent: Ergebnis, Nutzer, Erfolg, Grenzen, Umfang von v1 |
| [`adr/0001-plattform-basis.md`](adr/0001-plattform-basis.md) | Architekturentscheidung: Eigenbau auf Docker Compose und Caddy statt Dokploy |
| [`spec/01-systemarchitektur.md`](spec/01-systemarchitektur.md) | Komponenten, Grenzen, Datenfluss, Zustand auf dem Host |
| [`spec/02-agenten-api.md`](spec/02-agenten-api.md) | REST-Vertrag, Token-Rechte, Fehler, Quoten, MCP-Werkzeuge |
| [`spec/03-datenmodell-und-zustande.md`](spec/03-datenmodell-und-zustande.md) | Entitäten, Zustandsmaschinen, Reconciliation, TTL |
| [`spec/04-deployments.md`](spec/04-deployments.md) | Repository-Vertrag, Policy-Validator, Override, Build, Health, Rollback, Netzwerk |
| [`spec/05-installer.md`](spec/05-installer.md) | Beide Einzeiler, Parameter, Schritte, Vertrauensanker, DNS-Records |
| [`spec/06-sicherheit.md`](spec/06-sicherheit.md) | Schutzgüter, Bedrohungen, Maßnahmen, Restrisiken |
| [`plan/umsetzungsplan.md`](plan/umsetzungsplan.md) | Phasen, Spikes, Abhängigkeiten, Exit-Kriterien |
| [`plan/verifikation.md`](plan/verifikation.md) | Nachweise für Machbarkeit, Sicherheit und Betrieb |
| [`plan/fehlende-features.md`](plan/fehlende-features.md) | Plan der noch fehlenden Features (Prioritäten P0–P3, Abnahmekriterien) |
| [`plan/phase0.md`](plan/phase0.md) | Spikes S1, S1b und S2: Befehle, erwartete Ausgaben, Logs bei Fehlschlag |
| [`research/dokploy.md`](research/dokploy.md) | Recherche zu Dokploy |
| [`research/paas-alternativen.md`](research/paas-alternativen.md) | Vergleich mit Coolify, CapRover, Portainer, Dokku, Kamal |
| [`research/bausteine.md`](research/bausteine.md) | Docker, Caddy, PKI, DNS, TLS-Regeln, Begleitkomponenten |
| [`research/agent-maschine.md`](research/agent-maschine.md) | OpenCode, OMOS, Integrationsmuster |
