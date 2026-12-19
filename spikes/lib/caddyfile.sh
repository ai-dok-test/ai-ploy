#!/usr/bin/env bash
# Renders the Caddyfile that aiployd will generate in production.
#
# Usage: caddyfile.sh render   (reads the environment below, writes the Caddyfile to stdout)
#
#   CADDY_ADMIN   admin endpoint, e.g. unix//run/caddy/admin.sock
#   CA_DIR        directory that contains root.crt of the internal CA
#   BASE_DOMAIN   base domain, e.g. example.com
#   HTTP_PORT     default 80
#   HTTPS_PORT    default 443
#   BIND_ADDR     optional, e.g. 127.0.0.1 (for tests without root)
#   ROUTES        newline-separated lines: "<host> <upstream> [bcrypt-hash]"
#                 with a hash, the host is protected by basic auth (user "aiploy")
set -euo pipefail

render_caddyfile() {
  local http_port="${HTTP_PORT:-80}"
  local https_port="${HTTPS_PORT:-443}"
  local port_suffix=""
  [ "$https_port" != "443" ] && port_suffix=":${https_port}"
  local bind_line=""
  [ -n "${BIND_ADDR:-}" ] && bind_line=$'\tbind '"${BIND_ADDR}"

  cat <<EOF
{
	admin ${CADDY_ADMIN}
	skip_install_trust
	local_certs
	pki {
		ca local {
			name "ai-ploy Local Authority"
		}
	}
}

(ca_files) {
	root * ${CA_DIR}
	header Content-Type application/x-x509-ca-cert
	header Content-Disposition "attachment; filename=aiploy-root.crt"
	@root path /root.crt
	handle @root {
		file_server
	}
	handle {
		respond "Not found" 404
	}
}

http://ca.${BASE_DOMAIN}:${http_port} {
${bind_line}
	import ca_files
}

https://ca.${BASE_DOMAIN}:${https_port} {
${bind_line}
	import ca_files
}
EOF

  local line host upstream hash auth
  while read -r host upstream hash _rest; do
    [ -z "${host:-}" ] && continue
    auth=""
    if [ -n "${hash:-}" ]; then
      auth=$'\tbasic_auth {\n\t\taiploy '"${hash}"$'\n\t}'
    fi
    cat <<EOF

https://${host}:${https_port} {
${bind_line}
${auth}
	reverse_proxy ${upstream}
}

http://${host}:${http_port} {
${bind_line}
	redir https://{host}${port_suffix}{uri} 308
}
EOF
  done <<< "${ROUTES:-}"
}

if [ "${BASH_SOURCE[0]}" = "${0}" ]; then
  case "${1:-}" in
    render) render_caddyfile ;;
    *) echo "usage: $0 render" >&2; exit 2 ;;
  esac
fi
