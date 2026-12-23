# Intent: TOTP im Dashboard, vereinfachtes Agent-Enrollment

Status: Entscheidung des Operators vom 2026-12-23 im Interview (`interview-me`). Die
Zusammenfassung wurde nicht mit einem einzelnen „ja" quittiert; der Operator hat die
Umsetzung direkt und vollständig beauftragt: „mache Hebel 1 und 2, sowie TOTP anstelle
von p12 für das Dashboard. Plane es, setze es um und teste es mit den Testservern."
Die offene Frage aus dem Interview (p12-Weg ganz weg oder als Option) ist damit
entschieden: TOTP **anstelle** von p12.

Reference: `docs/intent/dashboard.md` (Dashboard-Intent, 2026-12-22),
`docs/plan/phaseE.md` (Plan), `docs/spec/06-sicherheit.md`, `docs/spec/07-dashboard.md`,
`docs/spec/02-agenten-api.md`.

## Outcome

Anmeldung am Dashboard im Browser ohne Client-Zertifikat: Passwort plus TOTP
(RFC 6238, `otpauth://`-URI und Base32-Geheimnis, damit KeePassXC, Vaultwarden und der
Bitwarden-Authenticator funktionieren). Ein Konto wird weiterhin nur mit dem
Einmal-Einrichtungstoken vom Host angelegt. HTTPS bleibt lokal über die eigene CA.
mTLS für API, Agents und Server↔Server bleibt unverändert.

## Users

Nur der Operator, von mehreren eigenen Endgeräten (iPhone/iPad, Laptop). Öffentlicher
Betrieb ist geplant, aber noch nicht eingerichtet.

## Why now

Der PKCS#12-Import ist auf mehreren Endgeräten unzuverlässig (iOS nur über Safari), und
der öffentliche Betrieb kommt. Beides zusammen macht den zweiten Faktor in Form eines
pro Gerät installierten Zertifikats untragbar.

## Success

- Neues Gerät heißt: Root-CA installieren, anmelden. Kein Zertifikatsimport, kein
  Einrichtungstoken pro Gerät.
- Bestehende Agents und angebundene Hosts laufen unverändert weiter; die API verlangt
  weiterhin ein Client-Zertifikat.
- Einen Agent einrichten ist ein Schritt im Dashboard statt zwei (API-Token und
  Enrollment-Token zusammen, fertige Installer-Zeile).
- Keine erzwungene Neu-Einrichtung nach einer langen Pause einer Agent-Maschine
  (Standard-Laufzeit der Client-Zertifikate hochgesetzt).

## Constraint

- mTLS zwischen Servern und Agents bleibt, wie es ist. Der zweite Faktor für Maschinen
  bleibt ein Zertifikat, das an den Token gebunden ist; ein später gestohlener API-Token
  allein nützt nichts.
- TOTP muss mit freien Passwortmanagern nutzbar sein: RFC 6238, 6 Stellen, 30 s,
  Base32-Geheimnis, `otpauth://`-URI (als QR-Code zum Scannen und als Text). Keine
  proprietäre App, kein Push-Verfahren.
- Öffentlich heißt ACME (`exposure: public` verlangt `tls_mode: acme`); dort entfällt die
  Root-CA-Installation, lokal bleibt sie.
- Dass beide Faktoren im selben Passwortmanager liegen, ist ein akzeptiertes Restrisiko.
- Geht der TOTP-Seed verloren, gibt es einen neuen Einrichtungstoken vom Host
  (`aiployd operator setup-code`); kein zweiter Wiederherstellungsweg.

## Out of scope

- Vereinfachung des Server↔Server-Enrollments über das Bündeln hinaus.
- Passkeys, mehrere Benutzerkonten, automatische Verteilung der Root-CA.
- Der öffentliche Betrieb selbst (nur die Voraussetzungen dafür).
- (erledigt 2026-12-23: Der QR-Code für das `otpauth://`-URI ist serverseitig als SVG
  ergänzt — `rsc.io/qr`, Go-Team, BSD, ohne Abhängigkeiten; kein Skript, keine externe
  Ressource.)
- Ein Freigabe-Flow statt Einmal-Geheimnis für Agents (im Interview als Hebel 3
  verworfen: einmaliger Aufwand, kein Wiederholungsbedarf).

## Decisions

| Entscheidung | Begründung |
|---|---|
| p12-/Browser-Zertifikatsweg entfällt | TOTP anstelle von p12; ein Weg statt zwei |
| TOTP ist Pflicht, nicht optional | Der zweite Faktor soll nicht abschaltbar sein |
| Hebel 1: Token + Enrollment-Token in einem Dashboard-Schritt | Kein Sicherheitsverlust; der zweite Faktor bleibt, der Schlüssel bleibt auf der Agent-Maschine |
| Hebel 2: Standard-Laufzeit der Client-Zertifikate hochsetzen | Der einzige wiederkehrende Handgriff ist die Neu-Einrichtung nach dem Ablauf |
| Enrollment allein mit dem API-Token kommt nicht | Ein gestohlener Token könnte sich selbst ein Zertifikat ausstellen; mTLS wäre kein zweiter Faktor mehr (T7) |
