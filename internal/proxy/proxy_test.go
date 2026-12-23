package proxy

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"aiploy/internal/config"
	"aiploy/internal/store"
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
// the CA id "local" and serves ca_dir only through the exact /root.crt
// matcher.
func TestRenderOfflineCA(t *testing.T) {
	cfg := config.Defaults()
	cfg.Domain = "example.com"
	cfg.CAMode = config.CAModeOffline
	cfg.CADir = "/var/lib/aiploy/pki"
	out := Render(cfg, []Route{{Host: "shop.dev.example.com", Upstream: "127.0.0.1:32768"}})
	t.Log("\n" + out)
	for _, want := range []string{
		"local_certs",
		"ca local {",
		"ai-ploy Local Authority",
		"\t\t\troot {\n\t\t\t\tcert \"/var/lib/aiploy/pki/root.crt\"\n\t\t\t}\n",
		"\t\t\tintermediate {\n\t\t\t\tcert \"/var/lib/aiploy/pki/intermediate.crt\"\n\t\t\t\tkey \"/var/lib/aiploy/pki/intermediate.key\"\n\t\t\t}\n",
		"\troot * \"/var/lib/aiploy/pki\"\n",
		"@root path /root.crt",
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
}

// TestRenderManagedCA: in managed mode the pki block is unchanged and the
// ca.<domain> site serves ca_dir with the exact /root.crt matcher and the
// 404 fallback for everything else (the intermediate key is unreachable).
func TestRenderManagedCA(t *testing.T) {
	cfg := config.Defaults()
	cfg.Domain = "example.com"
	out := Render(cfg, []Route{})
	t.Log("\n" + out)
	if !strings.Contains(out, "\tpki {\n\t\tca local {\n\t\t\tname \"ai-ploy Local Authority\"\n\t\t}\n\t}\n") {
		t.Fatalf("managed pki block changed\n%s", out)
	}
	if strings.Contains(out, "\t\t\troot {") || strings.Contains(out, "\t\t\tintermediate {") {
		t.Fatalf("managed render has offline blocks\n%s", out)
	}
	if !strings.Contains(out, "\troot * \"/var/lib/caddy/.local/share/caddy/pki/authorities/local\"\n") {
		t.Fatalf("managed render does not serve ca_dir\n%s", out)
	}
	if !strings.Contains(out, "@root path /root.crt\n") {
		t.Fatalf("the /root.crt matcher is gone\n%s", out)
	}
	if !strings.Contains(out, "\thandle {\n\t\trespond \"Not found\" 404\n\t}\n") {
		t.Fatalf("the 404 fallback is gone\n%s", out)
	}
}

// TestVerifyMTLSRendered: the startup verification demands the client_auth
// mode, the trust pool, the serial stamping, the X-Real-IP stamp and the
// generation deletion rule on the API block — and the same stamps on the
// dashboard block when dashboard_listen is set.
func TestVerifyMTLSRendered(t *testing.T) {
	cfg := mtlsTestCfg(config.MTLSRequired, "")
	cfg.Domain = "example.com"
	good := Render(cfg, []Route{
		{Host: "api.example.com", Upstream: "127.0.0.1:8080", APIRoute: true, Operator: true, Platform: true},
		{Host: "ai-ploy.example.com", Upstream: "127.0.0.1:8082", Operator: true, Platform: true},
	})
	if err := VerifyMTLSRendered(good, cfg); err != nil {
		t.Fatalf("a complete render must verify: %v", err)
	}
	// Phase E: a dashboard block that still demands a client certificate
	// (a persisted file from the old binary) must fail the verification.
	withDashAuth := strings.Replace(good,
		"https://ai-ploy.example.com:443 {",
		"https://ai-ploy.example.com:443 {\n\ttls {\n\t\tclient_auth {\n\t\t\tmode require_and_verify\n\t\t}\n\t}", 1)
	if err := VerifyMTLSRendered(withDashAuth, cfg); err == nil {
		t.Fatal("a dashboard block with client_auth must not verify (phase E)")
	}
	// Without a configured dashboard listener the dashboard block is not
	// required.
	cfgNoDash := cfg
	cfgNoDash.DashboardListen = ""
	if err := VerifyMTLSRendered(good, cfgNoDash); err != nil {
		t.Fatalf("a render without a dashboard must verify: %v", err)
	}
	// A stale Caddyfile without the client_auth block must fail.
	stale := strings.ReplaceAll(good, "client_auth {\n\t\t\tmode require_and_verify\n\t\t\ttrust_pool file \"/var/lib/aiploy/pki/client-ca.crt\"\n\t\t}", "")
	if err := VerifyMTLSRendered(stale, cfg); err == nil {
		t.Fatal("a Caddyfile without client_auth must not verify")
	}
	// A missing serial stamping must fail.
	noStamp := strings.ReplaceAll(good, "\t\theader_up X-Aiploy-Client-Serial {http.request.tls.client.serial}\n", "")
	if err := VerifyMTLSRendered(noStamp, cfg); err == nil {
		t.Fatal("a Caddyfile without the serial stamping must not verify")
	}
	// A wrong mode must fail.
	wrongMode := strings.ReplaceAll(good, "require_and_verify", "verify_if_given")
	if err := VerifyMTLSRendered(wrongMode, cfg); err == nil {
		t.Fatal("a wrong client_auth mode must not verify")
	}
	// Without an API site block at all there is nothing to verify.
	noAPISite := Render(cfg, []Route{{Host: "shop.dev.example.com", Upstream: "127.0.0.1:32768"}})
	if err := VerifyMTLSRendered(noAPISite, cfg); err == nil {
		t.Fatal("a Caddyfile without the API site must not verify")
	}
	// The verification is limited to the API site block: another site that
	// carries all the expected strings must not satisfy it. The API block
	// below lacks the serial stamp; the enroll block contains it.
	decoy := strings.ReplaceAll(good,
		"\t\theader_up X-Aiploy-Client-Serial {http.request.tls.client.serial}\n",
		"")
	decoy = strings.ReplaceAll(decoy,
		"https://enroll.example.com:443 {",
		"https://enroll.example.com:443 {\n\tmode require_and_verify\n\ttrust_pool file \"/var/lib/aiploy/pki/client-ca.crt\"\n\theader_up X-Aiploy-Client-Serial {http.request.tls.client.serial}\n\theader_up X-Aiploy-Client-Fingerprint {http.request.tls.client.fingerprint}")
	if err := VerifyMTLSRendered(decoy, cfg); err == nil {
		t.Fatal("expected strings in another site block must not satisfy the verification")
	}
	// A missing X-Real-IP stamp on the API block must fail (a browser- or
	// client-supplied X-Real-IP would reach the API unfiltered).
	noRealIP := strings.ReplaceAll(good, "\t\theader_up X-Real-IP {remote_host}\n", "")
	if err := VerifyMTLSRendered(noRealIP, cfg); err == nil {
		t.Fatal("a Caddyfile without the X-Real-IP stamp must not verify")
	}
	// A missing generation deletion rule must fail.
	noDeletion := strings.ReplaceAll(good, "\t\theader_up -X-Aiploy-Proxy-Generation\n", "")
	if err := VerifyMTLSRendered(noDeletion, cfg); err == nil {
		t.Fatal("a Caddyfile without the generation deletion rule must not verify")
	}
	// A persisted file that still carries a pending generation marker must
	// fail (the file is written on confirm/revert only, without a marker).
	staleGen := strings.ReplaceAll(good, "\t\theader_up -X-Aiploy-Proxy-Generation\n",
		"\t\theader_up X-Aiploy-Proxy-Generation \"abcd\"\n")
	if err := VerifyMTLSRendered(staleGen, cfg); err == nil {
		t.Fatal("a stale generation marker must not verify")
	}
	// With mTLS off nothing is required.
	if err := VerifyMTLSRendered("{}", mtlsTestCfg(config.MTLSOff, "")); err != nil {
		t.Fatalf("mTLS off must always verify: %v", err)
	}
}

// TestReloadPersistsWhenCaddyIsDown: when the admin socket is unreachable
// (connection error) the rendered configuration is persisted anyway and the
// error returned — otherwise a host with Caddy down could never get a
// Caddyfile. An HTTP error still leaves the file untouched.
func TestReloadPersistsWhenCaddyIsDown(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Defaults()
	cfg.CaddyAdminSock = filepath.Join(dir, "missing.sock")
	cfg.CaddyConfigPath = filepath.Join(dir, "caddy", "Caddyfile")

	if err := Reload(cfg, "rendered while caddy is down"); err == nil {
		t.Fatal("expected the dial error to be returned")
	} else if !strings.Contains(err.Error(), "caddy admin") {
		t.Fatalf("unexpected error: %v", err)
	}
	data, err := os.ReadFile(cfg.CaddyConfigPath)
	if err != nil {
		t.Fatalf("the Caddyfile was not persisted while Caddy is down: %v", err)
	}
	if string(data) != "rendered while caddy is down" {
		t.Fatalf("persisted content = %q", data)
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
		{Host: "api.example.com", Upstream: "127.0.0.1:8080", APIRoute: true, Operator: true, Platform: true},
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
		{Host: "api.example.com", Upstream: "127.0.0.1:8080", APIRoute: true, Operator: true, Platform: true},
	})
	t.Log("\n" + out)
	for _, want := range []string{
		"\t\tclient_auth {\n\t\t\tmode require_and_verify\n\t\t\ttrust_pool file \"/var/lib/aiploy/pki/client-ca.crt\"\n\t\t}\n",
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
	out := Render(cfg, []Route{{Host: "api.example.com", Upstream: "127.0.0.1:8080", APIRoute: true, Operator: true, Platform: true}})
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
	out := Render(cfg, []Route{{Host: "api.example.com", Upstream: "127.0.0.1:8080", APIRoute: true, Operator: true, Platform: true}})
	if strings.Contains(out, "@blocked") {
		t.Fatalf("an empty CIDR list rendered a matcher\n%s", out)
	}
	if !strings.Contains(out, "https://enroll.example.com:443") {
		t.Fatalf("the enroll vhost is missing\n%s", out)
	}
}

// TestReloadProbeDecidesAboutPersist (blocker I2): an admin-call error with
// a REACHABLE socket (timeout, reset) must not persist; the same error with
// a DEAD socket must persist (nothing else could ever write the file).
func TestReloadProbeDecidesAboutPersist(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "admin.sock")
	cfg := config.Defaults()
	cfg.CaddyAdminSock = sock
	cfg.CaddyConfigPath = filepath.Join(dir, "caddy", "Caddyfile")

	// A listening socket (Caddy is up) that the injected adminLoad fails on
	// (simulated timeout/reset after connect).
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	if err := os.MkdirAll(filepath.Dir(cfg.CaddyConfigPath), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg.CaddyConfigPath, []byte("old content"), 0o640); err != nil {
		t.Fatal(err)
	}

	orig := adminLoad
	t.Cleanup(func() { adminLoad = orig })
	adminLoad = func(_ string, content []byte) (int, []byte, error) {
		return 0, nil, fmt.Errorf("context deadline exceeded (Client.Timeout exceeded while awaiting headers)")
	}
	if err := Reload(cfg, "must not be persisted"); err == nil {
		t.Fatal("expected the admin error to be returned")
	}
	if data, rerr := os.ReadFile(cfg.CaddyConfigPath); rerr != nil || string(data) != "old content" {
		t.Fatalf("a reachable Caddy must keep its file untouched (got %q, %v)", data, rerr)
	}

	// The same error with a dead socket: the file is persisted for the next
	// start of Caddy.
	_ = srv.Close()
	_ = ln.Close()
	_ = os.Remove(sock)
	if err := Reload(cfg, "persisted while caddy is gone"); err == nil {
		t.Fatal("expected the admin error to be returned")
	}
	data, rerr := os.ReadFile(cfg.CaddyConfigPath)
	if rerr != nil {
		t.Fatalf("the file was not persisted while the socket is dead: %v", rerr)
	}
	if string(data) != "persisted while caddy is gone" {
		t.Fatalf("persisted content = %q", data)
	}
}

// TestRenderGenerationMarker: the pending switch stamps the generation on
// both operator sites; the plain render carries the deletion rule (the
// header is deleted, never set empty).
func TestRenderGenerationMarker(t *testing.T) {
	cfg := config.Defaults()
	cfg.Domain = "example.com"
	routes := []Route{
		{Host: "api.example.com", Upstream: "127.0.0.1:8080", APIRoute: true, Operator: true, Platform: true},
		{Host: "ai-ploy.example.com", Upstream: "127.0.0.1:8082", Operator: true, Platform: true},
		{Host: "shop.dev.example.com", Upstream: "127.0.0.1:32768"},
	}
	gen := "a1b2c3d4e5f60718"
	with := RenderGeneration(cfg, routes, gen)
	for _, host := range []string{"api.example.com", "ai-ploy.example.com"} {
		block := siteBlock(with, "https://"+host+":443")
		if !strings.Contains(block, "\t\theader_up X-Aiploy-Proxy-Generation \""+gen+"\"\n") {
			t.Fatalf("the operator site %s does not carry the generation marker\n%s", host, with)
		}
	}
	// The environment site carries neither marker nor deletion rule.
	envBlock := siteBlock(with, "https://shop.dev.example.com:443")
	if strings.Contains(envBlock, "X-Aiploy-Proxy-Generation") {
		t.Fatalf("a non-operator site carries the generation header\n%s", with)
	}
	// Without a generation the header is deleted on both operator sites.
	without := Render(cfg, routes)
	for _, host := range []string{"api.example.com", "ai-ploy.example.com"} {
		block := siteBlock(without, "https://"+host+":443")
		if !strings.Contains(block, "\t\theader_up -X-Aiploy-Proxy-Generation\n") {
			t.Fatalf("the operator site %s does not carry the deletion rule\n%s", host, without)
		}
		if strings.Contains(block, "header_up X-Aiploy-Proxy-Generation \"") {
			t.Fatalf("the operator site %s sets the generation header instead of deleting it\n%s", host, without)
		}
	}
}

// TestRenderDashboardSite: the dashboard site is an operator site —
// since phase E it carries NO client_auth block in any mode (the sign-in
// is password + TOTP), but in every mode the identity stamps and the
// generation line.
func TestRenderDashboardSite(t *testing.T) {
	routes := []Route{{Host: "ai-ploy.example.com", Upstream: "127.0.0.1:8082", Operator: true, Platform: true}}

	required := mtlsTestCfg(config.MTLSRequired, "10.0.0.0/8")
	block := siteBlock(Render(required, routes), "https://ai-ploy.example.com:443")
	if strings.Contains(block, "client_auth") {
		t.Fatalf("the dashboard site must NOT carry client_auth in the required mode (phase E)\n%s", block)
	}
	optional := mtlsTestCfg(config.MTLSOptional, "")
	block = siteBlock(Render(optional, routes), "https://ai-ploy.example.com:443")
	if strings.Contains(block, "client_auth") {
		t.Fatalf("the dashboard site must NOT carry client_auth in the optional mode (phase E)\n%s", block)
	}
	off := mtlsTestCfg(config.MTLSOff, "")
	block = siteBlock(Render(off, routes), "https://ai-ploy.example.com:443")
	if strings.Contains(block, "client_auth") {
		t.Fatalf("the dashboard site renders client_auth with mTLS off\n%s", block)
	}
	for _, want := range []string{
		"\t\theader_up X-Aiploy-Client-Serial {http.request.tls.client.serial}\n",
		"\t\theader_up X-Aiploy-Client-Fingerprint {http.request.tls.client.fingerprint}\n",
		"\t\theader_up X-Real-IP {remote_host}\n",
	} {
		if !strings.Contains(block, want) {
			t.Fatalf("the dashboard site misses the stamp %q\n%s", want, block)
		}
	}
	// The :80 redirect exists like for every other site.
	out := Render(off, routes)
	if !strings.Contains(out, "http://ai-ploy.example.com:80 {\n\tredir https://{host}{uri} 308\n}\n") {
		t.Fatalf("the dashboard :80 redirect is missing\n%s", out)
	}
}

// TestRenderSkipsPlatformShadowRoute: an environment route whose host
// equals a platform host is skipped with a log line; the platform's own
// routes are never skipped.
func TestRenderSkipsPlatformShadowRoute(t *testing.T) {
	cfg := config.Defaults()
	cfg.Domain = "example.com"
	out := Render(cfg, []Route{
		{Host: "api.example.com", Upstream: "127.0.0.1:8080", APIRoute: true, Operator: true, Platform: true},
		// An old project named "ai-ploy" (before the reservation) must not
		// shadow the dashboard site.
		{Host: "ai-ploy.example.com", Upstream: "127.0.0.1:39999"},
	})
	if strings.Contains(out, "reverse_proxy 127.0.0.1:39999") {
		t.Fatalf("the shadowing route was rendered\n%s", out)
	}
	if !strings.Contains(out, "reverse_proxy 127.0.0.1:8080") {
		t.Fatalf("the platform API site was skipped\n%s", out)
	}
	// A host that is no platform host is untouched.
	out = Render(cfg, []Route{{Host: "ai-ploy-test.example.com", Upstream: "127.0.0.1:39999"}})
	if !strings.Contains(out, "reverse_proxy 127.0.0.1:39999") {
		t.Fatalf("a non-platform host was skipped\n%s", out)
	}
}

// TestRoutesFromStoreAddsDashboardRoute: the dashboard site is in the route
// list exactly when dashboard_listen is set.
func TestRoutesFromStoreAddsDashboardRoute(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "db.sqlite"), filepath.Join(dir, "master.key"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	if err := st.CreateProject(store.Project{Name: "shop", RepoURL: "/tmp/shop"}); err != nil {
		t.Fatal(err)
	}
	env, err := st.CreateEnvironment("shop", "dev", "", "lan")
	if err != nil {
		t.Fatal(err)
	}
	env.Port = 32768
	env.State = "ready"
	if err := st.UpdateEnvironment(env); err != nil {
		t.Fatal(err)
	}

	cfg := config.Defaults()
	cfg.Domain = "example.com"
	routes, err := RoutesFromStore(cfg, st)
	if err != nil {
		t.Fatal(err)
	}
	var api, dash *Route
	for i := range routes {
		switch routes[i].Host {
		case "api.example.com":
			api = &routes[i]
		case "ai-ploy.example.com":
			dash = &routes[i]
		}
	}
	if api == nil || !api.Operator || !api.Platform {
		t.Fatalf("the API route is not a platform operator route: %+v", api)
	}
	if dash == nil || dash.Upstream != cfg.DashboardListen || !dash.Operator || !dash.Platform {
		t.Fatalf("the dashboard route is missing or wrong: %+v", dash)
	}
	// Without a dashboard listener there is no dashboard route.
	cfg.DashboardListen = ""
	routes, err = RoutesFromStore(cfg, st)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range routes {
		if r.Host == "ai-ploy.example.com" {
			t.Fatalf("the dashboard route was rendered with dashboard_listen empty: %+v", routes)
		}
	}
}

// TestLoadOnlyNeverPersists: the pending render is loaded but NEVER
// written — neither after a 2xx load nor when Caddy is down.
func TestLoadOnlyNeverPersists(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "admin.sock")
	cfg := config.Defaults()
	cfg.CaddyAdminSock = sock
	cfg.CaddyConfigPath = filepath.Join(dir, "caddy", "Caddyfile")

	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	seen := ""
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/load" {
			http.NotFound(w, r)
			return
		}
		body, _ := io.ReadAll(r.Body)
		seen = string(body)
		w.WriteHeader(http.StatusOK)
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	if err := LoadOnly(cfg, "pending render"); err != nil {
		t.Fatalf("LoadOnly: %v", err)
	}
	if seen != "pending render" {
		t.Fatalf("the admin API saw %q", seen)
	}
	if _, err := os.Stat(cfg.CaddyConfigPath); !os.IsNotExist(err) {
		t.Fatalf("a successful LoadOnly persisted the Caddyfile: %v", err)
	}

	// Caddy down: the error is returned, nothing is written.
	_ = srv.Close()
	_ = ln.Close()
	_ = os.Remove(sock)
	if err := LoadOnly(cfg, "rendered while caddy is down"); err == nil {
		t.Fatal("expected the dial error to be returned")
	}
	if _, err := os.Stat(cfg.CaddyConfigPath); !os.IsNotExist(err) {
		t.Fatalf("a failed LoadOnly persisted the Caddyfile: %v", err)
	}
}
