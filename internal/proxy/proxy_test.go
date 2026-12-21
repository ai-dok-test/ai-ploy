package proxy

import (
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"aiploy/internal/config"
)

func TestRenderInternalCA(t *testing.T) {
	cfg := config.Defaults()
	cfg.Domain = "example.com"
	out := Render(cfg, []Route{{Host: "shop.dev.example.com", Upstream: "127.0.0.1:32768"}})
	for _, want := range []string{"local_certs", "ai-ploy Local Authority", "ca.example.com", "shop.dev.example.com", "reverse_proxy 127.0.0.1:32768", "308"} {
		if !strings.Contains(out, want) {
			t.Fatalf("internal render fehlt %q\n%s", want, out)
		}
	}
}

func TestRenderACME(t *testing.T) {
	cfg := config.Defaults()
	cfg.Domain = "example.com"
	cfg.TLSMode = "acme"
	cfg.ACMEEmail = "ops@example.com"
	out := Render(cfg, []Route{{Host: "shop.dev.example.com", Upstream: "127.0.0.1:32768"}})
	if !strings.Contains(out, "email ops@example.com") {
		t.Fatalf("acme email fehlt\n%s", out)
	}
	if strings.Contains(out, "local_certs") {
		t.Fatalf("acme darf keine lokale CA nutzen\n%s", out)
	}
}

func TestRenderBasicAuth(t *testing.T) {
	cfg := config.Defaults()
	cfg.Domain = "example.com"
	out := Render(cfg, []Route{{Host: "x.prev.example.com", Upstream: "127.0.0.1:1", AuthHash: "$2a$10$abc"}})
	if !strings.Contains(out, "basic_auth") || !strings.Contains(out, "$2a$10$abc") {
		t.Fatalf("basic_auth fehlt\n%s", out)
	}
}

// TestRenderOfflineCA: in offline mode the pki block references the
// operator files in ca_dir (root without key, intermediate with key), keeps
// the CA id "local" and never serves ca_dir itself.
func TestRenderOfflineCA(t *testing.T) {
	cfg := config.Defaults()
	cfg.Domain = "example.com"
	cfg.CAMode = config.CAModeOffline
	cfg.CADir = "/var/lib/aiploy/pki"
	cfg.CAPublicDir = "/var/lib/aiploy/ca-public"
	out := Render(cfg, []Route{{Host: "shop.dev.example.com", Upstream: "127.0.0.1:32768"}})
	t.Log("\n" + out)
	for _, want := range []string{
		"local_certs",
		"ca local {",
		"ai-ploy Local Authority",
		"\t\t\troot {\n\t\t\t\tcert /var/lib/aiploy/pki/root.crt\n\t\t\t}\n",
		"\t\t\tintermediate {\n\t\t\t\tcert /var/lib/aiploy/pki/intermediate.crt\n\t\t\t\tkey /var/lib/aiploy/pki/intermediate.key\n\t\t\t}\n",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("offline render fehlt %q\n%s", want, out)
		}
	}
	// The CA id stays "local" (a custom id makes Caddy provision the default
	// local CA too, spike S-C1-b).
	if strings.Contains(out, "ca aiploy") || strings.Contains(out, "ca offline") {
		t.Fatalf("offline render changed the CA id\n%s", out)
	}
	// ca_dir holds the intermediate key and is never served.
	if strings.Contains(out, "root * /var/lib/aiploy/pki") {
		t.Fatalf("offline render serves ca_dir\n%s", out)
	}
	if !strings.Contains(out, "root * /var/lib/aiploy/ca-public") {
		t.Fatalf("offline render does not serve ca_public_dir\n%s", out)
	}
}

// TestRenderManagedServesPublicDir: in managed mode the pki block is
// unchanged and the ca.<domain> site serves ca_public_dir (with the exact
// /root.crt matcher), not ca_dir.
func TestRenderManagedServesPublicDir(t *testing.T) {
	cfg := config.Defaults()
	cfg.Domain = "example.com"
	cfg.CAPublicDir = "/var/lib/aiploy/ca-public"
	out := Render(cfg, []Route{})
	t.Log("\n" + out)
	if !strings.Contains(out, "\tpki {\n\t\tca local {\n\t\t\tname \"ai-ploy Local Authority\"\n\t\t}\n\t}\n") {
		t.Fatalf("managed pki block changed\n%s", out)
	}
	if strings.Contains(out, "\t\t\troot {") || strings.Contains(out, "\t\t\tintermediate {") {
		t.Fatalf("managed render has offline blocks\n%s", out)
	}
	if !strings.Contains(out, "\troot * /var/lib/aiploy/ca-public\n") {
		t.Fatalf("managed render does not serve ca_public_dir\n%s", out)
	}
	if !strings.Contains(out, "@root path /root.crt\n") {
		t.Fatalf("the /root.crt matcher is gone\n%s", out)
	}
	if strings.Contains(out, "root * /var/lib/caddy") {
		t.Fatalf("managed render serves ca_dir\n%s", out)
	}
}

// TestEnsurePublicRoot: the root certificate is published atomically with
// 0644 into a created directory; in managed mode a missing root.crt is not
// an error, in offline mode it is.
func TestEnsurePublicRoot(t *testing.T) {
	caDir := filepath.Join(t.TempDir(), "pki")
	pubDir := filepath.Join(t.TempDir(), "ca-public")
	if err := os.MkdirAll(caDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(caDir, "root.crt"), []byte("ROOT-V1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := config.Defaults()
	cfg.CADir = caDir
	cfg.CAPublicDir = pubDir

	if err := EnsurePublicRoot(cfg); err != nil {
		t.Fatalf("EnsurePublicRoot: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(pubDir, "root.crt"))
	if err != nil {
		t.Fatalf("published root missing: %v", err)
	}
	if string(data) != "ROOT-V1\n" {
		t.Fatalf("published root = %q", data)
	}
	info, err := os.Stat(filepath.Join(pubDir, "root.crt"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o644 {
		t.Fatalf("published root mode = %o, want 644", info.Mode().Perm())
	}
	dirInfo, err := os.Stat(pubDir)
	if err != nil {
		t.Fatal(err)
	}
	if dirInfo.Mode().Perm() != 0o755 {
		t.Fatalf("public dir mode = %o, want 755", dirInfo.Mode().Perm())
	}
	// A second run replaces the content and leaves no temp files behind.
	if err := os.WriteFile(filepath.Join(caDir, "root.crt"), []byte("ROOT-V2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := EnsurePublicRoot(cfg); err != nil {
		t.Fatalf("second EnsurePublicRoot: %v", err)
	}
	data, _ = os.ReadFile(filepath.Join(pubDir, "root.crt"))
	if string(data) != "ROOT-V2\n" {
		t.Fatalf("published root not updated: %q", data)
	}
	entries, _ := os.ReadDir(pubDir)
	for _, e := range entries {
		if strings.Contains(e.Name(), ".tmp") {
			t.Fatalf("temp file left behind: %s", e.Name())
		}
	}
	// Managed mode: a missing root.crt is skipped (Caddy provisions lazily).
	emptyDir := filepath.Join(t.TempDir(), "empty-ca")
	cfgManaged := cfg
	cfgManaged.CAMode = config.CAModeManaged
	cfgManaged.CADir = emptyDir
	cfgManaged.CAPublicDir = filepath.Join(t.TempDir(), "pub2")
	if err := EnsurePublicRoot(cfgManaged); err != nil {
		t.Fatalf("managed mode must skip a missing root.crt: %v", err)
	}
	if _, err := os.Stat(filepath.Join(cfgManaged.CAPublicDir, "root.crt")); !os.IsNotExist(err) {
		t.Fatal("managed mode published a root anyway")
	}
	// Offline mode: a missing root.crt is an error.
	cfgOffline := cfg
	cfgOffline.CAMode = config.CAModeOffline
	cfgOffline.CADir = emptyDir
	if err := EnsurePublicRoot(cfgOffline); err == nil {
		t.Fatal("offline mode must fail without root.crt")
	}
}

// TestReloadPersistsOnlyAfterSuccessfulLoad: a rejected configuration must
// never become the file on disk — a failed load leaves the existing file
// byte-identical, a successful load persists afterwards.
func TestReloadPersistsOnlyAfterSuccessfulLoad(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Defaults()
	cfg.CaddyAdminSock = filepath.Join(dir, "admin.sock")
	cfg.CaddyConfigPath = filepath.Join(dir, "caddy", "Caddyfile")

	orig := adminLoad
	t.Cleanup(func() { adminLoad = orig })

	// Failure before anything is written: the file does not exist and no
	// temp file is left behind.
	calls := 0
	adminLoad = func(_ string, content []byte) (int, []byte, error) {
		calls++
		return 400, []byte("compile error"), nil
	}
	if err := Reload(cfg, "new content"); err == nil {
		t.Fatal("expected an error for HTTP 400")
	}
	if calls != 1 {
		t.Fatalf("admin load called %d times, want 1", calls)
	}
	if _, err := os.Stat(cfg.CaddyConfigPath); !os.IsNotExist(err) {
		t.Fatalf("a failed load created the Caddyfile: %v", err)
	}

	// Failure with an existing file: byte-identical, no temp files.
	if err := os.MkdirAll(filepath.Dir(cfg.CaddyConfigPath), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg.CaddyConfigPath, []byte("old content"), 0o640); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(cfg.CaddyConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := Reload(cfg, "new content"); err == nil {
		t.Fatal("expected an error for HTTP 400")
	}
	after, err := os.ReadFile(cfg.CaddyConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) {
		t.Fatalf("a failed load changed the Caddyfile: %q -> %q", before, after)
	}
	entries, _ := os.ReadDir(filepath.Dir(cfg.CaddyConfigPath))
	for _, e := range entries {
		if strings.Contains(e.Name(), ".tmp") {
			t.Fatalf("temp file left behind: %s", e.Name())
		}
	}

	// Success: the load happens first, then the file is persisted.
	seen := ""
	adminLoad = func(_ string, content []byte) (int, []byte, error) {
		calls++
		seen = string(content)
		return 200, nil, nil
	}
	if err := Reload(cfg, "new content"); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	if seen != "new content" {
		t.Fatalf("the admin API did not see the content: %q", seen)
	}
	data, err := os.ReadFile(cfg.CaddyConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "new content" {
		t.Fatalf("a successful load did not persist the file: %q", data)
	}
}

// TestReloadViaUnixSocket: the real adminLoad speaks HTTP over the admin
// socket — an httptest server on a Unix socket stands in for Caddy. A 4xx
// leaves the file untouched, a 2xx persists it.
func TestReloadViaUnixSocket(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "admin.sock")
	cfg := config.Defaults()
	cfg.CaddyAdminSock = sock
	cfg.CaddyConfigPath = filepath.Join(dir, "caddy", "Caddyfile")

	status := http.StatusOK
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/load" {
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(status)
	}))
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv.Listener = ln
	srv.Start()
	t.Cleanup(srv.Close)

	if err := os.MkdirAll(filepath.Dir(cfg.CaddyConfigPath), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg.CaddyConfigPath, []byte("old content"), 0o640); err != nil {
		t.Fatal(err)
	}

	// Rejected: the file stays byte-identical.
	status = http.StatusBadRequest
	if err := Reload(cfg, "rejected content"); err == nil {
		t.Fatal("expected an error for HTTP 400")
	}
	data, err := os.ReadFile(cfg.CaddyConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "old content" {
		t.Fatalf("a rejected load changed the Caddyfile: %q", data)
	}

	// Accepted: the file is persisted after the 2xx.
	status = http.StatusOK
	if err := Reload(cfg, "accepted content"); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	data, err = os.ReadFile(cfg.CaddyConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "accepted content" {
		t.Fatalf("a successful load did not persist the file: %q", data)
	}
}

// mtlsTestCfg builds a config with a fixed PKI dir for the mTLS render tests.
func mtlsTestCfg(mode string, cidrs string) config.Config {
	cfg := config.Defaults()
	cfg.Domain = "example.com"
	cfg.PKIDir = "/var/lib/aiploy/pki"
	cfg.MTLSMode = mode
	cfg.MTLSEnrollCIDRs = cidrs
	return cfg
}

// TestRenderMTLSOff: no client_auth, no enroll vhost — but the identity
// headers are stamped in all modes.
func TestRenderMTLSOff(t *testing.T) {
	cfg := mtlsTestCfg(config.MTLSOff, "")
	out := Render(cfg, []Route{
		{Host: "api.example.com", Upstream: "127.0.0.1:8080", APIRoute: true},
		{Host: "shop.dev.example.com", Upstream: "127.0.0.1:32768"},
	})
	t.Log("\n" + out)
	if strings.Contains(out, "client_auth") || strings.Contains(out, "trust_pool") {
		t.Fatalf("off mode rendered client_auth\n%s", out)
	}
	if strings.Contains(out, "enroll.example.com") {
		t.Fatalf("off mode rendered the enroll vhost\n%s", out)
	}
	// The stamps are present in all modes (S-M-e: header_up overwrites
	// client-supplied headers).
	for _, want := range []string{
		"\t\theader_up X-Aiploy-Client-Serial {http.request.tls.client.serial}\n",
		"\t\theader_up X-Aiploy-Client-Fingerprint {http.request.tls.client.fingerprint}\n",
		"\t\theader_up X-Real-IP {remote_host}\n",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("the identity header stamp %q is missing\n%s", want, out)
		}
	}
	// The stamps belong to the API route only: the environment route stays a
	// plain reverse_proxy.
	if strings.Count(out, "header_up X-Aiploy-Client-Serial") != 1 {
		t.Fatalf("the API stamps are not limited to the API route\n%s", out)
	}
	if !strings.Contains(out, "reverse_proxy 127.0.0.1:32768\n") {
		t.Fatalf("the environment route is not a plain reverse_proxy\n%s", out)
	}
}

// TestRenderMTLSRequired: client_auth with require_and_verify, the client CA
// as trust pool, and the enroll vhost with the CIDR matcher.
func TestRenderMTLSRequired(t *testing.T) {
	cfg := mtlsTestCfg(config.MTLSRequired, "10.0.0.0/8, 192.168.1.0/24")
	out := Render(cfg, []Route{
		{Host: "api.example.com", Upstream: "127.0.0.1:8080", APIRoute: true},
	})
	t.Log("\n" + out)
	for _, want := range []string{
		"\t\tclient_auth {\n\t\t\tmode require_and_verify\n\t\t\ttrust_pool file /var/lib/aiploy/pki/client-ca.crt\n\t\t}\n",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("required render fehlt %q\n%s", want, out)
		}
	}
	// The enroll vhost with the CIDR matcher and the loopback upstream.
	for _, want := range []string{
		"https://enroll.example.com:443 {\n",
		"\t@blocked not remote_ip 10.0.0.0/8 192.168.1.0/24\n",
		"\trespond @blocked \"forbidden\" 403\n",
		"\treverse_proxy 127.0.0.1:8081 {\n\t\theader_up X-Real-IP {remote_host}\n\t}\n",
		"http://enroll.example.com:80 {\n\tredir https://{host}{uri} 308\n}\n",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("the enroll vhost fehlt %q\n%s", want, out)
		}
	}
	// The environment host is untouched (only the API route carries mTLS).
	cfgNoEnv := mtlsTestCfg(config.MTLSRequired, "")
	outNoEnv := Render(cfgNoEnv, []Route{{Host: "shop.dev.example.com", Upstream: "127.0.0.1:32768"}})
	if strings.Contains(outNoEnv, "client_auth") {
		t.Fatalf("a non-API route carries client_auth\n%s", outNoEnv)
	}
}

// TestRenderMTLSOptional: verify_if_given is the migration mode.
func TestRenderMTLSOptional(t *testing.T) {
	cfg := mtlsTestCfg(config.MTLSOptional, "10.1.2.3/32")
	out := Render(cfg, []Route{{Host: "api.example.com", Upstream: "127.0.0.1:8080", APIRoute: true}})
	if !strings.Contains(out, "\t\t\tmode verify_if_given\n") {
		t.Fatalf("optional renders not verify_if_given\n%s", out)
	}
	if !strings.Contains(out, "\t@blocked not remote_ip 10.1.2.3/32\n") {
		t.Fatalf("the single CIDR is missing in the matcher\n%s", out)
	}
}

// Without mtls_enroll_cidrs the enroll vhost has no matcher (any source).
func TestRenderMTLSEnrollWithoutCIDRs(t *testing.T) {
	cfg := mtlsTestCfg(config.MTLSOptional, "")
	out := Render(cfg, []Route{{Host: "api.example.com", Upstream: "127.0.0.1:8080", APIRoute: true}})
	if strings.Contains(out, "@blocked") {
		t.Fatalf("an empty CIDR list rendered a matcher\n%s", out)
	}
	if !strings.Contains(out, "https://enroll.example.com:443") {
		t.Fatalf("the enroll vhost is missing\n%s", out)
	}
}
