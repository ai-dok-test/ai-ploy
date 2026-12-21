// Package proxy generates the full Caddy configuration from the
// actual state (environments with a published port) and loads it via the
// Admin-API (Unix-Socket). Muster wie in spikes/lib/caddyfile.sh.
package proxy

import (
	"bytes"
	"context"
	"fmt"
	"io"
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
}

func Render(cfg config.Config, routes []Route) string {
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
			b.WriteString("\t\t\troot {\n\t\t\t\tcert " + filepath.Join(cfg.CADir, "root.crt") + "\n\t\t\t}\n")
			b.WriteString("\t\t\tintermediate {\n\t\t\t\tcert " + filepath.Join(cfg.CADir, "intermediate.crt") + "\n\t\t\t\tkey " + filepath.Join(cfg.CADir, "intermediate.key") + "\n\t\t\t}\n")
		}
		b.WriteString("\t\t}\n\t}\n")
	}
	b.WriteString("}\n\n")
	// The ca.<domain> site serves ca_public_dir, never ca_dir: ca_dir holds
	// private keys in offline mode (the intermediate key), the public
	// directory contains only the root certificate (see EnsurePublicRoot).
	b.WriteString("(ca_files) {\n")
	b.WriteString("\troot * " + cfg.CAPublicDir + "\n")
	b.WriteString("\theader Content-Type application/x-x509-ca-cert\n")
	b.WriteString("\theader Content-Disposition \"attachment; filename=aiploy-root.crt\"\n")
	b.WriteString("\t@root path /root.crt\n")
	b.WriteString("\thandle @root {\n\t\tfile_server\n\t}\n")
	b.WriteString("\thandle {\n\t\trespond \"Not found\" 404\n\t}\n")
	b.WriteString("}\n\n")
	b.WriteString("http://ca." + cfg.Domain + ":80 {\n\timport ca_files\n}\n\n")
	b.WriteString("https://ca." + cfg.Domain + ":443 {\n\timport ca_files\n}\n")

	for _, r := range routes {
		b.WriteString("\nhttps://" + r.Host + ":443 {\n")
		if r.AuthHash != "" {
			b.WriteString("\tbasic_auth {\n\t\taiploy " + r.AuthHash + "\n\t}\n")
		}
		if r.APIRoute {
			// mTLS as a second factor (phase C2): the client CA of the
			// platform is the only accepted trust pool. optional renders
			// verify_if_given (migration mode), required require_and_verify.
			if cfg.MTLSEnabled() {
				mode := "verify_if_given"
				if cfg.MTLSMode == config.MTLSRequired {
					mode = "require_and_verify"
				}
				b.WriteString("\ttls {\n\t\tclient_auth {\n\t\t\tmode " + mode + "\n\t\t\ttrust_pool file " + filepath.Join(cfg.PKIDir, pki.ClientCACertFile) + "\n\t\t}\n\t}\n")
			}
			// In all modes the identity headers are stamped (S-M-e):
			// header_up overwrites client-supplied headers, so a request can
			// never spoof its serial, fingerprint or source IP. The serial is
			// the decimal serial number; "<nil>" means no certificate.
			b.WriteString("\treverse_proxy " + r.Upstream + " {\n")
			b.WriteString("\t\theader_up X-Aiploy-Client-Serial {http.request.tls.client.serial}\n")
			b.WriteString("\t\theader_up X-Aiploy-Client-Fingerprint {http.request.tls.client.fingerprint}\n")
			b.WriteString("\t\theader_up X-Real-IP {remote_host}\n")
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

// EnsurePublicRoot publishes the root certificate of the CA in
// ca_public_dir: the ca.<domain> site serves only this directory, because
// ca_dir holds private keys in offline mode (the intermediate key). The
// copy is atomic (temp file + rename) and the file gets 0644.
//
// In managed mode a missing root.crt is not an error: Caddy provisions its
// CA lazily on the first certificate, and a later reload publishes it. In
// offline mode the file must exist (the config validation and the
// aiployd start check enforce this) and a failure is an error.
func EnsurePublicRoot(cfg config.Config) error {
	src := filepath.Join(cfg.CADir, "root.crt")
	data, err := os.ReadFile(src)
	if err != nil {
		if cfg.CAMode != config.CAModeOffline && os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("ca root certificate %s: %w", src, err)
	}
	if err := os.MkdirAll(cfg.CAPublicDir, 0o755); err != nil {
		return fmt.Errorf("create %s: %w", cfg.CAPublicDir, err)
	}
	dst := cfg.CAPublicRootPath()
	tmp := dst + fmt.Sprintf(".tmp-%d", os.Getpid())
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return fmt.Errorf("write %s: %w", tmp, err)
	}
	// In case the temp file already existed with another mode.
	_ = os.Chmod(tmp, 0o644)
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("publish %s: %w", dst, err)
	}
	return nil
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
// never become that file — a failed load leaves the existing file
// byte-identical and returns the error. Errors are returned so the caller
// can record them on the deployment; the platform stays operable even
// without a reload (Caddy keeps running with the old config and the old
// file).
func Reload(cfg config.Config, content string) error {
	status, body, err := adminLoad(cfg.CaddyAdminSock, []byte(content))
	if err != nil {
		return fmt.Errorf("caddy admin: %w", err)
	}
	if status >= 300 {
		return fmt.Errorf("caddy load HTTP %d: %s", status, string(body))
	}
	return persistCaddyfile(cfg.CaddyConfigPath, content)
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

// RoutesFromStore baut die Routenliste aus dem Datenbankzustand.
func RoutesFromStore(cfg config.Config, st *store.Store) ([]Route, error) {
	envs, err := st.ListEnvironments()
	if err != nil {
		return nil, err
	}
	routes := []Route{{Host: "api." + cfg.Domain, Upstream: cfg.Listen, APIRoute: true}}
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
	return routes, nil
}

func ReloadFromStore(cfg config.Config, st *store.Store) error {
	// Publish the root certificate before the render: the ca.<domain> site
	// serves ca_public_dir (see EnsurePublicRoot).
	if err := EnsurePublicRoot(cfg); err != nil {
		return err
	}
	routes, err := RoutesFromStore(cfg, st)
	if err != nil {
		return err
	}
	return Reload(cfg, Render(cfg, routes))
}
