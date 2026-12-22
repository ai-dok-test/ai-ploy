#!/usr/bin/env bash
# Spike S-D3 (docs/plan/phaseD.md, §1), run on test-03 as root:
# can a switch that makes the platform unreachable for a browser be reverted
# by the daemon alone — over the admin socket on loopback, without a browser?
#
# Throwaway Caddy (own admin socket, own data directory, port 9443), run as
# the caddy user like the platform's Caddy. The platform Caddy is not touched.
# Everything under $D is removed at the end.
#
#   A  good configuration (internal CA), file on disk
#   B1 must fail: ACME against an unroutable CA directory (contained)
#   B2 must fail: ACME (Let's Encrypt staging) for a name that does not resolve
#
# The throwaway Caddy cannot bind :80 (the platform's Caddy owns it, and the
# spike process has no CAP_NET_BIND_SERVICE): automatic redirects are off and
# the ACME issuers use the TLS-ALPN-01 challenge only. First run of 2026-12-22
# without these options: the http app tried to bind :80 and the load failed
# with "permission denied" — a rejected load, not the scenario of the spike.
# Each bad configuration is loaded WITHOUT writing the file (as the guarded
# switch does), then the site is probed as a browser would (root of the
# platform trusted) and as a client that ignores the certificate, then A is
# loaded again over the socket and the site is probed again.
set -uo pipefail
D=/tmp/sd3
PORT=9443
GOOD_HOST=sd3.test-03.lan
BAD_HOST=sd3-unroutable.example.net
SOCK=$D/admin.sock
cleanup() {
  [ -f "$D/caddy.pid" ] && kill "$(cat "$D/caddy.pid")" 2>/dev/null
  sleep 0.5
  rm -rf "$D"
}
trap cleanup EXIT
cleanup
mkdir -p "$D/data" "$D/config"
chown -R caddy:caddy "$D"
chmod 700 "$D"

cat > "$D/A.caddyfile" <<EOF
{
	admin unix//$SOCK
	local_certs
	skip_install_trust
	auto_https disable_redirects
	persist_config off
}
https://$GOOD_HOST:$PORT {
	tls internal
	respond "ok" 200
}
EOF
for v in B1 B2; do
  case $v in
    B1) dir=https://127.0.0.1:9/dir ;;
    B2) dir=https://acme-staging-v02.api.letsencrypt.org/directory ;;
  esac
  cat > "$D/$v.caddyfile" <<EOF
{
	admin unix//$SOCK
	email sd3@example.com
	skip_install_trust
	auto_https disable_redirects
	persist_config off
}
https://$BAD_HOST:$PORT {
	tls {
		issuer acme {
			dir $dir
			disable_http_challenge
		}
	}
	respond "gone" 200
}
EOF
done
cp "$D/A.caddyfile" "$D/Caddyfile"
chown caddy:caddy "$D"/*.caddyfile "$D/Caddyfile"

start_caddy() {
  runuser -u caddy -- env XDG_DATA_HOME="$D/data" XDG_CONFIG_HOME="$D/config" HOME="$D" \
    /usr/bin/caddy run --adapter caddyfile --config "$D/Caddyfile" --pidfile "$D/caddy.pid" \
    >>"$D/caddy.log" 2>&1 &
  for _ in $(seq 1 50); do
    [ -S "$SOCK" ] && break
    sleep 0.1
  done
  sleep 0.5
}
load() { # load <file>: load without persisting; prints status and duration
  local start end
  start=$(date +%s.%N)
  out=$(curl -sS -o "$D/load.out" -w '%{http_code}' --max-time 60 --unix-socket "$SOCK" \
    -X POST -H 'Content-Type: text/caddyfile' -H 'Cache-Control: must-revalidate' \
    --data-binary @"$1" http://localhost/load 2>&1)
  end=$(date +%s.%N)
  echo "  load $(basename "$1"): HTTP $out in $(python3 -c "print(round($end-$start,2))") s $(head -c 200 "$D/load.out" 2>/dev/null)"
}
probe() { # probe <label> <host-as-sni>
  local code body
  body=$(curl -sS -o "$D/probe.out" -w '%{http_code}' --max-time 8 --resolve "$2:$PORT:127.0.0.1" \
    --cacert "$D/data/caddy/pki/authorities/local/root.crt" "https://$2:$PORT/" 2>&1)
  echo "  probe $1 (browser: platform root trusted): HTTP $body $(head -c 80 "$D/probe.out" 2>/dev/null)"
  body=$(curl -sS -o "$D/probe.out" -w '%{http_code}' --max-time 8 -k --resolve "$2:$PORT:127.0.0.1" \
    "https://$2:$PORT/" 2>&1)
  echo "  probe $1 (client that ignores the certificate): HTTP $body $(head -c 80 "$D/probe.out" 2>/dev/null)"
}

echo "caddy $(caddy version | cut -d' ' -f1), port $PORT, socket $SOCK"
start_caddy
[ -S "$SOCK" ] || { echo "FAIL: admin socket missing"; cat "$D/caddy.log"; exit 1; }
echo "started with A (file on disk)"
probe "A/good-host" "$GOOD_HOST"

for bad in B1 B2; do
  echo
  echo "== switch to $bad (loaded, file NOT written) =="
  load "$D/$bad.caddyfile"
  echo "  admin socket answers: $(curl -sS -o /dev/null -w '%{http_code}' --unix-socket "$SOCK" http://localhost/config/ 2>&1)"
  probe "$bad/bad-host" "$BAD_HOST"
  probe "$bad/good-host" "$GOOD_HOST"
  echo "  revert: load A again over the socket"
  load "$D/A.caddyfile"
  probe "reverted/good-host" "$GOOD_HOST"
  echo "  caddy log (last 6 lines about certificates/ACME):"
  grep -iE 'acme|certificate|challenge|"error"' "$D/caddy.log" | python3 -c '
import sys, json
for line in sys.stdin.read().splitlines()[-6:]:
    try:
        d = json.loads(line); print("    %s %s: %s" % (d.get("level"), d.get("logger"), d.get("msg"))[:230])
    except Exception:
        print("    " + line[:230])'
  : > "$D/caddy.log"
done

echo
echo "== Caddy restart while $BAD_HOST config is loaded (file still A) =="
load "$D/B1.caddyfile"
kill "$(cat "$D/caddy.pid")" 2>/dev/null
sleep 1
start_caddy
echo "  restarted from the file"
echo "  active config: $(curl -sS --unix-socket "$SOCK" http://localhost/config/ | grep -o 'sd3[a-z0-9.-]*' | sort -u | tr '\n' ' ')"
probe "restart/good-host" "$GOOD_HOST"

echo
echo "== load of a syntactically invalid configuration (rejected) =="
printf '{\n\tadmin unix//%s\n}\nhttps://x:%s {\n\trespond "a" 200\n' "$SOCK" "$PORT" > "$D/BAD.caddyfile"
load "$D/BAD.caddyfile"
probe "after-reject/good-host" "$GOOD_HOST"
exit 0
