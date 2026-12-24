// Package proxy generates the full Caddy configuration from the
// actual state (environments with a published port) and loads it via the
// Admin-API (Unix-Socket). Muster wie in spikes/lib/caddyfile.sh.
package proxy

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"aiploy/internal/config"
	"aiploy/internal/pki"
	"aiploy/internal/store"
)

type Route struct {
	Host     string
	Upstream string // 127.0.0.1:<port>
	AuthHash string // optional bcrypt hash for basic_auth
	APIRoute bool
	// Operator marks an operator-facing site (the API and the dashboard,
	// phase D): it is rendered with header_up overwrites for the identity
	// headers, the client_auth block when mTLS is enabled, and the
	// generation marker of a pending guarded switch. APIRoute implies an
	// operator site.
	Operator bool
	// Platform marks a route that IS a platform site (added by
	// RoutesFromStore). Render skips environment routes whose host equals a
	// platform host; the platform's own routes must never be skipped.
	Platform bool
	// AgentUI marks the agent-UI site (docs/plan/agent-ui.md §6.2): the
	// web UI of the OpenCode container, behind the gate (password + TOTP).
	// The block is rendered with the gate matcher and the forward_auth of
	// the gate — and, like the dashboard, WITHOUT a client_auth block: the
	// access is a password and a TOTP code, not a client certificate.
	AgentUI bool
	// GateUpstream is the loopback listener of the gate (agent_ui_listen).
	// It is only used by an AgentUI route.
	GateUpstream string
}

// The path prefix of the gate (docs/plan/agent-ui.md §6.3). The whole
// prefix belongs to the gate: the sign-in forms, the logout and the
// forward_auth endpoint — and, with it, the stylesheet of the gate.
const agentUIGatePrefix = "/__aiploy"

// The path of the forward_auth endpoint of the gate: Caddy asks it before
// it proxies a request to the OpenCode container.
const agentUIAuthPath = agentUIGatePrefix + "/auth"

// The environment variable that carries the Basic header of the OpenCode
// server. Caddy runs with --environ, so the Caddyfile can read it; the
// browser never sees it (Caddy overwrites the header of the request).
const agentUIBasicEnv = "AIPLOY_AGENTUI_BASIC"

// agentUICookieStrip is the regular expression that removes the cookies
// of the gate from the request that goes to the OpenCode container. The
// session cookie IS the credential (the database keeps only its SHA-256):
// the third-party container must not receive it — it would be a session
// that bypasses the password and the TOTP for everyone who can read the
// request headers of the container.
const agentUICookieStrip = `__Host-opencode_(session|pending|csrf_login|csrf_totp|csrf_totp_setup)=[^;\s]*`

// platformHosts returns the hosts the platform itself serves. An
// environment route with one of these hosts is skipped by Render: a
// project name reserved since phase D (e.g. "ai-ploy") must not shadow a
// platform site.
func platformHosts(cfg config.Config) map[string]bool {
	hosts := map[string]bool{
		"api." + cfg.Domain:     true,
		"enroll." + cfg.Domain:  true,
		"ca." + cfg.Domain:      true,
		"ai-ploy." + cfg.Domain: true,
	}
	// The agent-UI (opencode.<domain>) is a platform site as well: a
	// project must not shadow the web UI of the agent.
	if cfg.AgentUIEnabled() {
		hosts[cfg.AgentUIHostname()] = true
	}
	return hosts
}

func Render(cfg config.Config, routes []Route) string {
	return RenderGeneration(cfg, routes, "")
}

// RenderGeneration renders the configuration with the given generation
// marker on the operator sites. A non-empty generation is the pending
// guarded switch (loaded into Caddy, never persisted — the file on disk
// never carries a marker); the empty generation renders the deletion rule
// (header_up -X-Aiploy-Proxy-Generation), so a stale marker of a previous
// pending switch is deleted from every request on the operator sites.
func RenderGeneration(cfg config.Config, routes []Route, generation string) string {
	skip := platformHosts(cfg)
	var b strings.Builder
	b.WriteString("{\n")
	b.WriteString("\tadmin unix//" + cfg.CaddyAdminSock + "\n")
	if cfg.TLSMode == "acme" {
		if cfg.ACMEEmail != "" {
			b.WriteString("\temail " + cfg.ACMEEmail + "\n")
		}
		b.WriteString("\tskip_install_trust\n")
	} else {
		b.WriteString("\tskip_install_trust\n")
		b.WriteString("\tlocal_certs\n")
		b.WriteString("\tpki {\n")
		// The CA id stays "local": a custom id makes Caddy provision the
		// default local CA as well and install it into the system trust
		// store (spike S-C1-b).
		b.WriteString("\t\tca local {\n")
		b.WriteString("\t\t\tname \"ai-ploy Local Authority\"\n")
		if cfg.CAMode == config.CAModeOffline {
			// Offline root CA: the host holds only a rotatable intermediate,
			// the root certificate is provided without its key (S-C1-a).
			// The paths are quoted: they are interpolated and must survive
			// even if a future path ever contained characters Caddy would
			// tokenize (config.Validate already rejects whitespace).
			b.WriteString("\t\t\troot {\n\t\t\t\tcert \"" + filepath.Join(cfg.CADir, "root.crt") + "\"\n\t\t\t}\n")
			b.WriteString("\t\t\tintermediate {\n\t\t\t\tcert \"" + filepath.Join(cfg.CADir, "intermediate.crt") + "\"\n\t\t\t\tkey \"" + filepath.Join(cfg.CADir, "intermediate.key") + "\"\n\t\t\t}\n")
		}
		b.WriteString("\t\t}\n\t}\n")
	}
	b.WriteString("}\n\n")
	// The ca.<domain> site serves ca_dir directly. That is safe despite the
	// key material in it (offline mode holds intermediate.key there): the
	// file_server only ever answers the exact matchers "@root path
	// /root.crt" and "@der path /root.cer"
	// — every other request (including /intermediate.key) falls into the
	// catch-all handle and is answered with 404. A separate public copy of
	// the root was dropped because it left a 404 window on a fresh host,
	// where Caddy creates root.crt lazily and EnsurePublicRoot only ran on
	// reloads.
	// The root is served in two forms through two exact matchers: PEM as
	// /root.crt (agent installer, attach, aiploy client) and DER as
	// /root.cer (the form iOS, iPadOS, Android and Windows install as a
	// trusted root; a PEM file named .crt is refused there). root.cer is
	// generated from root.crt before every render (EnsureRootDER); when it
	// does not exist yet, that matcher answers 404 like the catch-all.
	b.WriteString("(ca_files) {\n")
	b.WriteString("\troot * \"" + cfg.CADir + "\"\n")
	b.WriteString("\t@root path /root.crt\n")
	b.WriteString("\theader @root Content-Type application/x-x509-ca-cert\n")
	b.WriteString("\theader @root Content-Disposition \"attachment; filename=aiploy-root.crt\"\n")
	b.WriteString("\thandle @root {\n\t\tfile_server\n\t}\n")
	b.WriteString("\t@der path /root.cer\n")
	b.WriteString("\theader @der Content-Type application/pkix-cert\n")
	b.WriteString("\theader @der Content-Disposition \"attachment; filename=aiploy-root.cer\"\n")
	b.WriteString("\thandle @der {\n\t\tfile_server\n\t}\n")
	b.WriteString("\thandle {\n\t\trespond \"Not found\" 404\n\t}\n")
	b.WriteString("}\n\n")
	b.WriteString("http://ca." + cfg.Domain + ":80 {\n\timport ca_files\n}\n\n")
	b.WriteString("https://ca." + cfg.Domain + ":443 {\n\timport ca_files\n}\n")

	for _, r := range routes {
		// A reserved project name that exists since before the reservation
		// must never shadow a platform site: skip the route loudly.
		if skip[r.Host] && !r.Platform {
			log.Printf("proxy: skipping the route for %s: the host is reserved for the platform; rename the project to restore the site", r.Host)
			continue
		}
		operator := r.Operator || r.APIRoute
		if r.AgentUI && !cfg.AgentUIEnabled() {
			// The gate is switched off: the agent-UI has no site (the
			// route list of the store never carries one, but a hand-made
			// list must not resurrect it).
			log.Printf("proxy: skipping the agent-UI route for %s: the gate is switched off (agent_ui_listen is empty)", r.Host)
			continue
		}
		b.WriteString("\nhttps://" + r.Host + ":443 {\n")
		if r.AgentUI {
			// The agent-UI site (docs/plan/agent-ui.md §7): the gate
			// answers the sign-in and the forward_auth, everything else
			// goes to the OpenCode container — with the Basic header of
			// the container, which the browser never sees.
			//
			// The matcher covers the whole gate prefix: the forms, the
			// logout, the forward_auth endpoint and the stylesheet of the
			// gate. A path outside of it needs a valid session, otherwise
			// the forward_auth sends the browser to the sign-in.
			b.WriteString("\t@gate path " + agentUIGatePrefix + "/*\n")
			b.WriteString("\thandle @gate {\n")
			b.WriteString("\t\treverse_proxy " + r.GateUpstream + " {\n")
			b.WriteString("\t\t\theader_up X-Real-IP {remote_host}\n")
			b.WriteString("\t\t}\n")
			b.WriteString("\t}\n")
			b.WriteString("\thandle {\n")
			b.WriteString("\t\tforward_auth " + r.GateUpstream + " {\n")
			b.WriteString("\t\t\turi " + agentUIAuthPath + "\n")
			// The source address of the subrequest is stamped here as
			// well: the gate trusts X-Real-IP (audit, rate limit).
			b.WriteString("\t\t\theader_up X-Real-IP {remote_host}\n")
			b.WriteString("\t\t}\n")
			b.WriteString("\t\treverse_proxy " + r.Upstream + " {\n")
			b.WriteString("\t\t\theader_up X-Aiploy-Client-Serial {http.request.tls.client.serial}\n")
			b.WriteString("\t\t\theader_up X-Aiploy-Client-Fingerprint {http.request.tls.client.fingerprint}\n")
			b.WriteString("\t\t\theader_up X-Real-IP {remote_host}\n")
			if generation != "" {
				b.WriteString("\t\t\theader_up X-Aiploy-Proxy-Generation \"" + generation + "\"\n")
			} else {
				b.WriteString("\t\t\theader_up -X-Aiploy-Proxy-Generation\n")
			}
			// The Basic header of the OpenCode server comes from the
			// environment of Caddy (the browser never sees the
			// password). The variable holds the COMPLETE header value
			// ("Basic <base64>"), so it is used as it is — a "Basic "
			// in front of it would double the scheme and the server
			// would answer 401.
			b.WriteString("\t\t\theader_up Authorization \"{env." + agentUIBasicEnv + "}\"\n")
			// The cookies of the gate are the credential of the session:
			// the container must not receive them. The header_up form with
			// a regular expression removes them from the Cookie header
			// (Caddy replaces every match).
			b.WriteString("\t\t\theader_up Cookie \"" + agentUICookieStrip + "\" \"\"\n")
			b.WriteString("\t\t}\n")
			b.WriteString("\t}\n")
			b.WriteString("}\n\n")
			b.WriteString("http://" + r.Host + ":80 {\n\tredir https://{host}{uri} 308\n}\n")
			continue
		}
		if r.AuthHash != "" {
			b.WriteString("\tbasic_auth {\n\t\taiploy " + r.AuthHash + "\n\t}\n")
		}
		if operator {
			// mTLS as a second factor (phase C2) is rendered only for the
			// API site: the client CA of the platform is the only accepted
			// trust pool. optional renders verify_if_given (migration
			// mode), required require_and_verify. The dashboard site
			// (phase E) carries NO client_auth: the operator signs in there
			// with password + TOTP, and its in-process dispatch is exempt
			// from the certificate binding (the dispatch marker lives in
			// the request context and cannot be set over HTTP).
			if cfg.MTLSEnabled() && r.APIRoute {
				mode := "verify_if_given"
				if cfg.MTLSMode == config.MTLSRequired {
					mode = "require_and_verify"
				}
				b.WriteString("\ttls {\n\t\tclient_auth {\n\t\t\tmode " + mode + "\n\t\t\ttrust_pool file \"" + filepath.Join(cfg.PKIDir, pki.ClientCACertFile) + "\"\n\t\t}\n\t}\n")
			}
			// In all modes the identity headers are stamped (S-M-e):
			// header_up overwrites client-supplied headers, so a request can
			// never spoof its serial, fingerprint or source IP. The serial is
			// the decimal serial number; "<nil>" means no certificate.
			// The generation line proves (marker) or denies (deletion rule)
			// a pending guarded switch; see RenderGeneration.
			b.WriteString("\treverse_proxy " + r.Upstream + " {\n")
			b.WriteString("\t\theader_up X-Aiploy-Client-Serial {http.request.tls.client.serial}\n")
			b.WriteString("\t\theader_up X-Aiploy-Client-Fingerprint {http.request.tls.client.fingerprint}\n")
			b.WriteString("\t\theader_up X-Real-IP {remote_host}\n")
			if generation != "" {
				b.WriteString("\t\theader_up X-Aiploy-Proxy-Generation \"" + generation + "\"\n")
			} else {
				b.WriteString("\t\theader_up -X-Aiploy-Proxy-Generation\n")
			}
			b.WriteString("\t}\n")
		} else {
			b.WriteString("\treverse_proxy " + r.Upstream + "\n")
		}
		b.WriteString("}\n\n")
		b.WriteString("http://" + r.Host + ":80 {\n\tredir https://{host}{uri} 308\n}\n")
	}

	// The enrollment vhost: a second listener behind Caddy, reachable only
	// when mTLS is enabled. With mtls_enroll_cidrs the sources outside the
	// CIDRs are blocked in the Caddyfile.
	if cfg.MTLSEnabled() {
		b.WriteString("\nhttps://enroll." + cfg.Domain + ":443 {\n")
		if cidrs := cfg.EnrollCIDRs(); len(cidrs) > 0 {
			b.WriteString("\t@blocked not remote_ip " + strings.Join(cidrs, " ") + "\n")
			b.WriteString("\trespond @blocked \"forbidden\" 403\n")
		}
		b.WriteString("\treverse_proxy " + cfg.EnrollListen + " {\n\t\theader_up X-Real-IP {remote_host}\n\t}\n")
		b.WriteString("}\n")
		b.WriteString("http://enroll." + cfg.Domain + ":80 {\n\tredir https://{host}{uri} 308\n}\n")
	}
	return b.String()
}

// adminLoad posts the configuration to the admin API of the Caddy instance
// listening on the given Unix socket and returns the HTTP status and the
// response body. It is a package variable so that the tests can inject a
// fake admin API.
var adminLoad = func(sockPath string, content []byte) (int, []byte, error) {
	client := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
				return net.Dial("unix", sockPath)
			},
		},
	}
	req, err := http.NewRequest(http.MethodPost, "http://localhost/load", bytes.NewReader(content))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "text/caddyfile")
	req.Header.Set("Cache-Control", "must-revalidate")
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, body, nil
}

// Reload loads the configuration via the admin API and persists the
// Caddyfile afterwards. The order matters: the file on disk is what Caddy
// starts from after a restart, so a configuration that Caddy rejected must
// never become that file — a failed load (HTTP error) leaves the existing
// file byte-identical and returns the error.
//
// The one exception: when Caddy is really not reachable (the admin socket
// accepts no connection at all, e.g. right after a restore), the rendered
// configuration is persisted anyway and the error returned — otherwise
// nothing could ever write the Caddyfile on a host whose Caddy is down. Any
// other admin-call error (timeout, reset while Caddy is up) must not
// persist: the socket is probed with a short dial, and only a failing dial
// counts as "Caddy is down". An HTTP error never persists.
//
// Errors are returned so the caller can record them on the deployment; the
// platform stays operable even without a reload (Caddy keeps running with
// the old config and, on HTTP errors, the old file).
func Reload(cfg config.Config, content string) error {
	status, body, err := adminLoad(cfg.CaddyAdminSock, []byte(content))
	if err != nil {
		// The admin call failed. Persist only when Caddy is genuinely not
		// reachable (nothing is listening on the socket); when something
		// answers, the running Caddy must keep its file untouched.
		if caddyReachable(cfg.CaddyAdminSock) {
			return fmt.Errorf("caddy admin: %w", err)
		}
		if perr := persistCaddyfile(cfg.CaddyConfigPath, content); perr != nil {
			return fmt.Errorf("caddy admin: %w (persisting the Caddyfile failed as well: %v)", err, perr)
		}
		return fmt.Errorf("caddy admin: %w", err)
	}
	if status >= 300 {
		return fmt.Errorf("caddy load HTTP %d: %s", status, string(body))
	}
	return persistCaddyfile(cfg.CaddyConfigPath, content)
}

// LoadOnly loads the configuration via the admin API and NEVER persists:
// neither after a 2xx load nor when Caddy is down. It is the load of the
// pending guarded switch (spec 07 §4.1.2): the file on disk stays the
// confirmed configuration, so a Caddy restart during the window returns to
// the previous configuration on its own. Everything else behaves like
// Reload (the same error surface, the same "Caddy is down" probe logic —
// a load error is a load error, there is just nothing to write).
func LoadOnly(cfg config.Config, content string) error {
	status, body, err := adminLoad(cfg.CaddyAdminSock, []byte(content))
	if err != nil {
		return fmt.Errorf("caddy admin: %w", err)
	}
	if status >= 300 {
		return fmt.Errorf("caddy load HTTP %d: %s", status, string(body))
	}
	return nil
}

// caddyReachable probes the admin socket with a short dial: true when
// something is listening (even if the load itself just failed or timed
// out).
func caddyReachable(sockPath string) bool {
	conn, err := net.DialTimeout("unix", sockPath, time.Second)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

// persistCaddyfile writes the Caddyfile atomically (temp file + rename). It
// is only called after a successful load. Caddy runs as its own user and
// must be able to read the file at startup: set group caddy (fallback:
// world-readable).
func persistCaddyfile(path, content string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	tmp := path + fmt.Sprintf(".tmp-%d", os.Getpid())
	if err := os.WriteFile(tmp, []byte(content), 0o640); err != nil {
		return err
	}
	if grp, err := user.LookupGroup("caddy"); err == nil {
		if gid, err := strconv.Atoi(grp.Gid); err == nil {
			_ = os.Chown(tmp, -1, gid)
		}
	} else {
		_ = os.Chmod(tmp, 0o644)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// RoutesFromStore baut die Routenliste aus dem Datenbankzustand. The
// platform's own routes (API, dashboard) are marked as operator sites and
// as platform routes: an environment route whose host equals a platform
// host is skipped by Render, but the platform's own routes never are.
func RoutesFromStore(cfg config.Config, st *store.Store) ([]Route, error) {
	envs, err := st.ListEnvironments()
	if err != nil {
		return nil, err
	}
	routes := []Route{{
		Host: "api." + cfg.Domain, Upstream: cfg.Listen,
		APIRoute: true, Operator: true, Platform: true,
	}}
	for _, e := range envs {
		if e.Port <= 0 || e.DestroyedAt != "" {
			continue
		}
		if e.State != "ready" && e.State != "failed" && e.State != "deploying" {
			// keep the route as long as a port is published (dev failed state).
			if e.Port <= 0 {
				continue
			}
		}
		r := Route{
			Host:     e.Host(cfg.Domain),
			Upstream: fmt.Sprintf("127.0.0.1:%d", e.Port),
		}
		if e.AccessMode == "token" && e.AccessHash != "" {
			r.AuthHash = e.AccessHash
		}
		routes = append(routes, r)
	}
	// The dashboard site (phase D, spec 07 §1): only rendered when the
	// dashboard listener is configured (loopback-or-empty is validated at
	// start-up). Like the API site it is an operator site: identity stamps
	// and the generation marker — but, since phase E, no client_auth: the
	// browser sign-in is password + TOTP, not a client certificate.
	if cfg.DashboardListen != "" {
		routes = append(routes, Route{
			Host: "ai-ploy." + cfg.Domain, Upstream: cfg.DashboardListen,
			Operator: true, Platform: true,
		})
	}
	// The agent-UI site (docs/plan/agent-ui.md §6.2): the web UI of the
	// OpenCode container behind the gate. It is rendered only when the
	// gate listener is configured (an empty agent_ui_listen switches the
	// whole agent-UI off). The route carries no client_auth: the access is
	// a password and a TOTP code.
	if cfg.AgentUIEnabled() {
		routes = append(routes, Route{
			Host: cfg.AgentUIHostname(), Upstream: cfg.AgentUIUpstream,
			GateUpstream: cfg.AgentUIListen,
			Operator:     true, Platform: true, AgentUI: true,
		})
	}
	return routes, nil
}

func ReloadFromStore(cfg config.Config, st *store.Store) error {
	routes, err := RoutesFromStore(cfg, st)
	if err != nil {
		return err
	}
	return Reload(cfg, Render(cfg, routes))
}

// generationDeletionRule is the header_up line the persisted render always
// carries on the operator sites: without a pending switch the generation
// header is deleted, so a stale marker can never reach a handler (a
// persisted file NEVER contains a pending marker — the marker lives only
// in the configuration that is loaded during the confirmation window).
const generationDeletionRule = "header_up -X-Aiploy-Proxy-Generation"

// VerifyMTLSRendered checks a persisted Caddyfile against the mTLS
// expectations of the configuration. Only site blocks are verified (a
// substring match over the whole file could be satisfied by an unrelated
// site). The API block must carry the client_auth block with the
// configured mode, the client CA as trust pool and both identity stamps,
// plus the X-Real-IP stamp and the generation deletion rule. The
// dashboard block (phase E) must carry the stamps, X-Real-IP and the
// generation deletion rule — and must NOT carry a client_auth block at
// all: a persisted file from the old binary that still demands a browser
// certificate fails here instead of silently locking the operator out of
// the sign-in. No block may carry a pending generation marker, because
// the persisted file is written on confirm/revert only, without a marker.
// Anything missing leaves the API reachable with a bearer token only (or
// spoofs an identity header) and must fail the startup verification.
func VerifyMTLSRendered(caddyfile string, cfg config.Config) error {
	if !cfg.MTLSEnabled() {
		return nil
	}
	mode := "verify_if_given"
	if cfg.MTLSMode == config.MTLSRequired {
		mode = "require_and_verify"
	}
	trustPool := "trust_pool file \"" + filepath.Join(cfg.PKIDir, pki.ClientCACertFile) + "\""
	checkBlock := func(name, header string) error {
		block := siteBlock(caddyfile, header)
		if block == "" {
			return fmt.Errorf("the Caddyfile has no %s site block", header)
		}
		for _, want := range []string{
			"mode " + mode,
			trustPool,
			"header_up X-Aiploy-Client-Serial {http.request.tls.client.serial}",
			"header_up X-Aiploy-Client-Fingerprint {http.request.tls.client.fingerprint}",
			"header_up X-Real-IP {remote_host}",
			generationDeletionRule,
		} {
			if !strings.Contains(block, want) {
				return fmt.Errorf("the %s site block is missing %q", name, want)
			}
		}
		if strings.Contains(block, "header_up X-Aiploy-Proxy-Generation \"") {
			return fmt.Errorf("the %s site block carries a pending generation marker; the persisted file must never contain one", name)
		}
		return nil
	}
	if err := checkBlock("API", "https://api."+cfg.Domain+":443"); err != nil {
		return err
	}
	// The dashboard block is verified only when the dashboard is switched
	// on (dashboard_listen loopback-or-empty is a start-up setting). Since
	// phase E it must NOT demand a client certificate: the stamps and the
	// generation rule stay, a client_auth block fails the verification.
	if cfg.DashboardListen != "" {
		block := siteBlock(caddyfile, "https://ai-ploy."+cfg.Domain+":443")
		if block == "" {
			return fmt.Errorf("the Caddyfile has no dashboard site block")
		}
		if strings.Contains(block, "client_auth") {
			return fmt.Errorf("the dashboard site block carries a client_auth block; the dashboard sign-in is password + TOTP, not a client certificate (phase E) — re-render the proxy configuration")
		}
		for _, want := range []string{
			"header_up X-Aiploy-Client-Serial {http.request.tls.client.serial}",
			"header_up X-Aiploy-Client-Fingerprint {http.request.tls.client.fingerprint}",
			"header_up X-Real-IP {remote_host}",
			generationDeletionRule,
		} {
			if !strings.Contains(block, want) {
				return fmt.Errorf("the dashboard site block is missing %q", want)
			}
		}
		if strings.Contains(block, "header_up X-Aiploy-Proxy-Generation \"") {
			return fmt.Errorf("the dashboard site block carries a pending generation marker; the persisted file must never contain one")
		}
	}
	return nil
}

// VerifyAgentUIRendered checks a persisted Caddyfile against the
// expectations of the agent-UI (docs/plan/agent-ui.md §6.2). It runs
// independently of the mTLS mode: the gate is a password + TOTP gate and
// its block must exist as soon as the gate is switched on.
//
// The block must carry the forward_auth of the gate, the Basic header of
// the OpenCode server (from the environment — never a secret in the
// file), the identity stamps, the X-Real-IP stamp and the generation
// deletion rule. It must NOT carry a client_auth block: a persisted file
// that demands a browser certificate would lock the operator out of the
// sign-in.
func VerifyAgentUIRendered(caddyfile string, cfg config.Config) error {
	if !cfg.AgentUIEnabled() {
		return nil
	}
	host := cfg.AgentUIHostname()
	block := siteBlock(caddyfile, "https://"+host+":443")
	if block == "" {
		return fmt.Errorf("the Caddyfile has no agent-UI site block for %s", host)
	}
	if strings.Contains(block, "client_auth") {
		return fmt.Errorf("the agent-UI site block carries a client_auth block; the sign-in is password + TOTP, not a client certificate — re-render the proxy configuration")
	}
	for _, want := range []string{
		"@gate path " + agentUIGatePrefix + "/*",
		"forward_auth " + cfg.AgentUIListen,
		"uri " + agentUIAuthPath,
		"reverse_proxy " + cfg.AgentUIUpstream,
		"reverse_proxy " + cfg.AgentUIListen,
		"header_up Authorization \"{env." + agentUIBasicEnv + "}\"",
		"header_up X-Aiploy-Client-Serial {http.request.tls.client.serial}",
		"header_up X-Aiploy-Client-Fingerprint {http.request.tls.client.fingerprint}",
		"header_up X-Real-IP {remote_host}",
		generationDeletionRule,
	} {
		if !strings.Contains(block, want) {
			return fmt.Errorf("the agent-UI site block is missing %q", want)
		}
	}
	if strings.Contains(block, "header_up X-Aiploy-Proxy-Generation \"") {
		return fmt.Errorf("the agent-UI site block carries a pending generation marker; the persisted file must never contain one")
	}
	return nil
}

// siteBlock extracts the block that starts with the given site header line
// ("... {") up to its matching closing brace. It returns "" when the header
// is not present.
func siteBlock(caddyfile, header string) string {
	start := strings.Index(caddyfile, header+" {")
	if start < 0 {
		return ""
	}
	depth := 0
	for i := start + len(header); i < len(caddyfile); i++ {
		switch caddyfile[i] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return caddyfile[start : i+1]
			}
		}
	}
	return ""
}
