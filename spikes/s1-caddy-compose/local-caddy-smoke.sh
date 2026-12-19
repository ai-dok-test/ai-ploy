#!/usr/bin/env bash
# S1, Caddy-Teil: lokaler Rauchtest ohne Docker und ohne root.
#
# Prüft: interne CA, Auslieferung der Root-CA über HTTP und HTTPS, kein Zugriff auf
# den privaten Schlüssel, HTTPS-Route mit eigener CA, HTTP-Redirect, Zertifikat pro Host,
# dynamisches Neuladen über die Admin-API.
#
# Voraussetzungen: curl, openssl, python3, tar. Caddy wird bei Bedarf in ein
# temporäres Verzeichnis geladen. Es wird nichts am System verändert.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
WORK="${WORK:-$(mktemp -d /tmp/aiploy-s1-XXXXXX)}"
KEEP="${KEEP:-0}"
CADDY_VERSION="${CADDY_VERSION:-2.11.9}"
DOMAIN="${DOMAIN:-spike.test}"
HTTP_PORT="${HTTP_PORT:-18080}"
HTTPS_PORT="${HTTPS_PORT:-18443}"
UP1="${UP1:-19000}"
UP2="${UP2:-19001}"
HOST="shop.dev.${DOMAIN}"

pass=0
fail=0
ok()   { echo "PASS  $1"; pass=$((pass + 1)); }
bad()  { echo "FAIL  $1"; fail=$((fail + 1)); }
need() { command -v "$1" >/dev/null 2>&1 || { echo "missing: $1" >&2; exit 2; }; }
need curl; need openssl; need python3; need tar

PIDS=()
cleanup() {
  for p in "${PIDS[@]:-}"; do kill "$p" >/dev/null 2>&1 || true; done
  if [ "$KEEP" = "1" ]; then echo "Arbeitsverzeichnis bleibt: $WORK"; else rm -rf "$WORK"; fi
}
trap cleanup EXIT

mkdir -p "$WORK/bin" "$WORK/data" "$WORK/up1" "$WORK/up2"
printf 'ok\n' > "$WORK/up1/healthz"; printf 'v1\n' > "$WORK/up1/index.html"
printf 'ok\n' > "$WORK/up2/healthz"; printf 'v2\n' > "$WORK/up2/index.html"

if [ -n "${CADDY_BIN:-}" ]; then
  CADDY="$CADDY_BIN"
elif command -v caddy >/dev/null 2>&1; then
  CADDY="$(command -v caddy)"
else
  curl -fsSL "https://github.com/caddyserver/caddy/releases/download/v${CADDY_VERSION}/caddy_${CADDY_VERSION}_linux_amd64.tar.gz" -o "$WORK/caddy.tgz"
  tar -xzf "$WORK/caddy.tgz" -C "$WORK/bin" caddy
  CADDY="$WORK/bin/caddy"
fi

export XDG_DATA_HOME="$WORK/data"
CADDY_ADMIN="unix//${WORK}/admin.sock"
CA_DIR="${WORK}/data/caddy/pki/authorities/local"
mkdir -p "$WORK/emptycap"

# Der Test darf den Trust-Store des Systems nicht verändern (Caddy installiert sonst
# seine Root-CA, wenn die Konfiguration nicht stimmt). Zustand vorher merken.
trust_state() { ls /usr/local/share/ca-certificates/ 2>/dev/null; ls /etc/ssl/certs 2>/dev/null | grep -i caddy || true; }
TRUST_BEFORE="$(trust_state)"

render() {
  CADDY_ADMIN="$CADDY_ADMIN" CA_DIR="$CA_DIR" BASE_DOMAIN="$DOMAIN" \
    HTTP_PORT="$HTTP_PORT" HTTPS_PORT="$HTTPS_PORT" BIND_ADDR="127.0.0.1" \
    ROUTES="${HOST} $1" bash "$ROOT/spikes/lib/caddyfile.sh" render > "$WORK/Caddyfile"
}

python3 -m http.server "$UP1" --bind 127.0.0.1 --directory "$WORK/up1" >"$WORK/up1.log" 2>&1 &
PIDS+=($!)
python3 -m http.server "$UP2" --bind 127.0.0.1 --directory "$WORK/up2" >"$WORK/up2.log" 2>&1 &
PIDS+=($!)

render "127.0.0.1:${UP1}"
"$CADDY" validate --config "$WORK/Caddyfile" --adapter caddyfile >"$WORK/validate.log" 2>&1 \
  && ok "Caddyfile ist gültig" || { bad "Caddyfile ist gültig"; cat "$WORK/validate.log"; }

"$CADDY" run --config "$WORK/Caddyfile" >"$WORK/caddy.log" 2>&1 &
PIDS+=($!)
for _ in $(seq 1 75); do [ -S "$WORK/admin.sock" ] && break; sleep 0.2; done
[ -S "$WORK/admin.sock" ] && ok "Admin-Socket vorhanden" || { bad "Admin-Socket vorhanden"; cat "$WORK/caddy.log"; exit 1; }

curl -fsS --unix-socket "$WORK/admin.sock" http://localhost/config/ 2>/dev/null | grep -q '"apps"' \
  && ok "Admin-API liefert die Konfiguration" || bad "Admin-API liefert die Konfiguration"

# Root-CA über HTTP
code=$(curl -s -o "$WORK/root.crt" -w '%{http_code}' --resolve "ca.${DOMAIN}:${HTTP_PORT}:127.0.0.1" "http://ca.${DOMAIN}:${HTTP_PORT}/root.crt")
[ "$code" = "200" ] && ok "Root-CA über HTTP erreichbar" || bad "Root-CA über HTTP erreichbar (HTTP $code)"
openssl x509 -in "$WORK/root.crt" -noout -subject >/dev/null 2>&1 \
  && ok "Root-CA ist ein gültiges Zertifikat" || bad "Root-CA ist ein gültiges Zertifikat"
subj=$(openssl x509 -in "$WORK/root.crt" -noout -subject 2>/dev/null || true)
case "$subj" in *"ai-ploy Local Authority"*) ok "Root-CA trägt den Namen der Plattform" ;; *) bad "Root-CA trägt den Namen der Plattform ($subj)" ;; esac
ct=$(curl -s -o /dev/null -w '%{content_type}' --resolve "ca.${DOMAIN}:${HTTP_PORT}:127.0.0.1" "http://ca.${DOMAIN}:${HTTP_PORT}/root.crt")
[ "$ct" = "application/x-x509-ca-cert" ] && ok "Content-Type der CA stimmt" || bad "Content-Type der CA stimmt ($ct)"
code=$(curl -s -o /dev/null -w '%{http_code}' --resolve "ca.${DOMAIN}:${HTTP_PORT}:127.0.0.1" "http://ca.${DOMAIN}:${HTTP_PORT}/root.key")
[ "$code" = "404" ] && ok "privater Schlüssel ist nicht abrufbar" || bad "privater Schlüssel ist nicht abrufbar (HTTP $code)"

# HTTPS mit und ohne CA. --capath auf ein leeres Verzeichnis stellt sicher, dass nur die
# angegebene CA-Datei (bzw. gar keine) für die Prüfung verwendet wird, nicht der System-Store.
body=$(curl -fsS --cacert "$WORK/root.crt" --capath "$WORK/emptycap" --resolve "${HOST}:${HTTPS_PORT}:127.0.0.1" "https://${HOST}:${HTTPS_PORT}/healthz" 2>/dev/null || true)
[ "$body" = "ok" ] && ok "Umgebung ist mit der CA über HTTPS erreichbar" || bad "Umgebung ist mit der CA über HTTPS erreichbar ($body)"
if curl -fsS --capath "$WORK/emptycap" --resolve "${HOST}:${HTTPS_PORT}:127.0.0.1" "https://${HOST}:${HTTPS_PORT}/healthz" >/dev/null 2>&1; then
  bad "ohne CA wird die Verbindung abgelehnt"
else
  ok "ohne CA wird die Verbindung abgelehnt"
fi

# Redirect
code=$(curl -s -o /dev/null -w '%{http_code}' --resolve "${HOST}:${HTTP_PORT}:127.0.0.1" "http://${HOST}:${HTTP_PORT}/")
[ "$code" = "308" ] && ok "HTTP leitet auf HTTPS weiter" || bad "HTTP leitet auf HTTPS weiter (HTTP $code)"

# CA über HTTPS
code=$(curl -s -o /dev/null -w '%{http_code}' --cacert "$WORK/root.crt" --capath "$WORK/emptycap" --resolve "ca.${DOMAIN}:${HTTPS_PORT}:127.0.0.1" "https://ca.${DOMAIN}:${HTTPS_PORT}/root.crt")
[ "$code" = "200" ] && ok "Root-CA über HTTPS erreichbar" || bad "Root-CA über HTTPS erreichbar (HTTP $code)"

# Zertifikat pro Host
san=$(openssl s_client -connect "127.0.0.1:${HTTPS_PORT}" -servername "$HOST" </dev/null 2>/dev/null | openssl x509 -noout -ext subjectAltName 2>/dev/null || true)
case "$san" in *"$HOST"*) ok "Blattzertifikat enthält den Host" ;; *) bad "Blattzertifikat enthält den Host ($san)" ;; esac
# Kette prüfen: Blatt -> Intermediate -> ausgelieferte Root-CA
openssl s_client -connect "127.0.0.1:${HTTPS_PORT}" -servername "$HOST" -showcerts </dev/null >"$WORK/chain.pem" 2>/dev/null || true
python3 - "$WORK/chain.pem" "$WORK/leaf.pem" "$WORK/inter.pem" <<'PY'
import sys
blocks, cur = [], []
for line in open(sys.argv[1], errors="replace"):
    if line.startswith("-----BEGIN CERTIFICATE-----"):
        cur = [line]
    elif cur:
        cur.append(line)
        if line.startswith("-----END CERTIFICATE-----"):
            blocks.append("".join(cur))
            cur = []
open(sys.argv[2], "w").write(blocks[0] if blocks else "")
open(sys.argv[3], "w").write("".join(blocks[1:]))
PY
if openssl verify -CAfile "$WORK/root.crt" -untrusted "$WORK/inter.pem" "$WORK/leaf.pem" >"$WORK/verify.log" 2>&1; then
  ok "Blattzertifikat stammt aus der ausgelieferten CA"
else
  bad "Blattzertifikat stammt aus der ausgelieferten CA"
  sed 's/^/      /' "$WORK/verify.log"
fi

# Dynamisches Neuladen: anderer Upstream, gleiche Route
render "127.0.0.1:${UP2}"
if curl -fsS --unix-socket "$WORK/admin.sock" -H 'Content-Type: text/caddyfile' -H 'Cache-Control: must-revalidate' \
    --data-binary @"$WORK/Caddyfile" http://localhost/load >/dev/null 2>&1; then
  body=$(curl -fsS --cacert "$WORK/root.crt" --capath "$WORK/emptycap" --resolve "${HOST}:${HTTPS_PORT}:127.0.0.1" "https://${HOST}:${HTTPS_PORT}/" 2>/dev/null || true)
  [ "$body" = "v2" ] && ok "Route nach dem Neuladen zeigt auf den neuen Upstream" || bad "Route nach dem Neuladen zeigt auf den neuen Upstream ($body)"
else
  bad "Neuladen über die Admin-API"
fi

# Der Trust-Store des Systems muss unverändert sein
if [ "$(trust_state)" = "$TRUST_BEFORE" ]; then
  ok "Trust-Store des Systems unverändert"
else
  bad "Trust-Store des Systems verändert"
  echo "      Caddy hat eine Root-CA installiert. Entfernen mit:"
  echo "      rm -f /usr/local/share/ca-certificates/Caddy_*.crt /etc/ssl/certs/Caddy_*.pem && update-ca-certificates"
fi

echo
echo "S1-Caddy-Rauchtest: ${pass} bestanden, ${fail} fehlgeschlagen"
[ "$fail" -eq 0 ]
