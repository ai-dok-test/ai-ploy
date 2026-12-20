// Package proxy erzeugt die vollständige Caddy-Konfiguration aus dem
// Ist-Zustand (Umgebungen mit veröffentlichtem Port) und lädt sie über die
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
	"aiploy/internal/store"
)

type Route struct {
	Host     string
	Upstream string // 127.0.0.1:<port>
	AuthHash string // optional bcrypt-Hash für basic_auth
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
		b.WriteString("\tpki {\n\t\tca local {\n\t\t\tname \"ai-ploy Local Authority\"\n\t\t}\n\t}\n")
	}
	b.WriteString("}\n\n")
	b.WriteString("(ca_files) {\n")
	b.WriteString("\troot * " + cfg.CADir + "\n")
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
		b.WriteString("\treverse_proxy " + r.Upstream + "\n")
		b.WriteString("}\n\n")
		b.WriteString("http://" + r.Host + ":80 {\n\tredir https://{host}{uri} 308\n}\n")
	}
	return b.String()
}

// Reload schreibt die Konfigurationsdatei und lädt sie über die Admin-API.
// Fehler werden zurückgegeben, damit der Aufrufer sie im Deployment vermerkt;
// die Plattform bleibt auch ohne Reload bedienbar (Caddy läuft mit alter Config).
func Reload(cfg config.Config, content string) error {
	if err := os.MkdirAll(filepath.Dir(cfg.CaddyConfigPath), 0o750); err != nil {
		return err
	}
	tmp := cfg.CaddyConfigPath + ".tmp"
	if err := os.WriteFile(tmp, []byte(content), 0o640); err != nil {
		return err
	}
	// Caddy läuft als eigener User und muss die Datei beim Start lesen können:
	// Gruppe caddy setzen (Fallback: group-lesbar für alle).
	if grp, err := user.LookupGroup("caddy"); err == nil {
		if gid, err := strconv.Atoi(grp.Gid); err == nil {
			_ = os.Chown(tmp, -1, gid)
		}
	} else {
		_ = os.Chmod(tmp, 0o644)
	}
	if err := os.Rename(tmp, cfg.CaddyConfigPath); err != nil {
		return err
	}
	client := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
				return net.Dial("unix", cfg.CaddyAdminSock)
			},
		},
	}
	req, err := http.NewRequest(http.MethodPost, "http://localhost/load", bytes.NewReader([]byte(content)))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "text/caddyfile")
	req.Header.Set("Cache-Control", "must-revalidate")
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("caddy admin: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 300 {
		return fmt.Errorf("caddy load HTTP %d: %s", resp.StatusCode, string(body))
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
			// Route trotzdem führen, solange ein Port veröffentlicht ist (dev-Fehlerstand).
			if e.Port <= 0 {
				continue
			}
		}
		r := Route{
			Host:     config.EnvHost(e.Project, e.Kind, cfg.Domain),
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
	routes, err := RoutesFromStore(cfg, st)
	if err != nil {
		return err
	}
	return Reload(cfg, Render(cfg, routes))
}
