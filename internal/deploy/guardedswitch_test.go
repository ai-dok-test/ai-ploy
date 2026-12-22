package deploy

// The guarded switch seen from the deploy side (phase D Pass 3, spec 07
// §4.1.2): Manager.ReloadProxy (the path of every route refresh) runs
// under the settings manager's switch mutex — during a pending switch it
// loads the overlay without persisting, after a revert the confirmed
// render is loaded last, and concurrent reloads never interleave.

import (
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"aiploy/internal/config"
	"aiploy/internal/settings"
	"aiploy/internal/store"
)

// guardedFixture: a deploy manager with an attached settings manager whose
// proxy loads go to a recording fake Caddy admin API on a Unix socket.
type guardedFixture struct {
	t      *testing.T
	mgr    *Manager
	set    *settings.Manager
	cfg    config.Config
	bodies []string
	events []string // "begin"/"end" per load
	mu     sync.Mutex
}

func newGuardedFixture(t *testing.T, seed map[string]string) *guardedFixture {
	t.Helper()
	dir := t.TempDir()
	sock := filepath.Join(dir, "caddy.sock")
	cfg := config.Defaults()
	cfg.Domain = "guarded.example.com"
	cfg.CaddyAdminSock = sock
	cfg.CaddyConfigPath = filepath.Join(dir, "caddy", "Caddyfile")
	cfg.PKIDir = "/var/lib/aiploy/pki"

	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen on the fake admin socket: %v", err)
	}
	f := &guardedFixture{t: t, cfg: cfg}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/load" {
			http.NotFound(w, r)
			return
		}
		body, _ := io.ReadAll(r.Body)
		f.mu.Lock()
		f.events = append(f.events, "begin")
		f.mu.Unlock()
		time.Sleep(5 * time.Millisecond) // an overlap would show in the events
		f.mu.Lock()
		f.bodies = append(f.bodies, string(body))
		f.events = append(f.events, "end")
		f.mu.Unlock()
		w.WriteHeader(http.StatusOK)
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	st, err := store.Open(filepath.Join(dir, "db.sqlite"), filepath.Join(dir, "master.key"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { st.Close() })
	if len(seed) > 0 {
		if err := st.SetSettings(seed); err != nil {
			t.Fatalf("seed rows: %v", err)
		}
	}
	set, err := settings.New(config.File{Config: cfg, Present: map[string]bool{}}, st, func(string) string { return "" })
	if err != nil {
		t.Fatalf("settings.New: %v", err)
	}
	f.set = set
	f.mgr = NewManager(cfg, st)
	f.mgr.UseSettings(set)
	return f
}

func (f *guardedFixture) lastBody() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.bodies) == 0 {
		return ""
	}
	return f.bodies[len(f.bodies)-1]
}

func (f *guardedFixture) caddyfile() string {
	f.t.Helper()
	data, err := os.ReadFile(f.cfg.CaddyConfigPath)
	if err != nil {
		f.t.Fatalf("reading the Caddyfile: %v", err)
	}
	return string(data)
}

// TestGuardedSwitchRouteRefreshDuringPending: the route refresh of a
// deployment (ReloadProxy) during a pending switch loads the overlay and
// leaves the Caddyfile byte-identical; after the revert the confirmed
// render is loaded last and persisted.
func TestGuardedSwitchRouteRefreshDuringPending(t *testing.T) {
	f := newGuardedFixture(t, map[string]string{"mtls_mode": "optional"})
	now := time.Now().UTC()

	p, err := f.set.StartSwitch(map[string]string{"mtls_mode": "off"}, 120, now)
	if err != nil {
		t.Fatalf("StartSwitch: %v", err)
	}

	// The route refresh during the window: the file stays untouched (it
	// does not even exist yet) and the loaded render carries the overlay.
	if err := f.mgr.ReloadProxy(); err != nil {
		t.Fatalf("ReloadProxy during the switch: %v", err)
	}
	if _, err := os.Stat(f.cfg.CaddyConfigPath); !os.IsNotExist(err) {
		t.Fatalf("the route refresh persisted the pending render: %v", err)
	}
	body := f.lastBody()
	if !strings.Contains(body, "header_up X-Aiploy-Proxy-Generation \""+p.Generation+"\"") ||
		strings.Contains(body, "client_auth") {
		t.Fatalf("the route refresh did not load the overlay\n%s", body)
	}

	// After the revert the confirmed render is loaded last: no marker, the
	// confirmed optional mode, persisted (a later Caddy start runs it).
	if err := f.set.Revert("operator", now.Add(time.Second)); err != nil {
		t.Fatalf("Revert: %v", err)
	}
	if err := f.mgr.ReloadProxy(); err != nil {
		t.Fatalf("ReloadProxy after the revert: %v", err)
	}
	body = f.lastBody()
	if strings.Contains(body, "header_up X-Aiploy-Proxy-Generation \"") ||
		!strings.Contains(body, "verify_if_given") {
		t.Fatalf("the confirmed render was not loaded last\n%s", body)
	}
	if file := f.caddyfile(); file != body {
		t.Fatalf("the persisted Caddyfile differs from the last loaded render")
	}
}

// TestGuardedSwitchReloadProxyCfgOverlayWins: the blue-green switch
// reloads with its own snapshot; a pending overlay wins over it.
func TestGuardedSwitchReloadProxyCfgOverlayWins(t *testing.T) {
	f := newGuardedFixture(t, map[string]string{"mtls_mode": "optional"})
	now := time.Now().UTC()

	p, err := f.set.StartSwitch(map[string]string{"mtls_mode": "off"}, 120, now)
	if err != nil {
		t.Fatalf("StartSwitch: %v", err)
	}
	// The caller's snapshot still carries optional; the overlay (off) wins.
	caller := f.mgr.Cfg()
	if caller.MTLSMode != config.MTLSOptional {
		t.Fatalf("the caller's snapshot = %q, want optional", caller.MTLSMode)
	}
	if err := f.mgr.ReloadProxyCfg(caller); err != nil {
		t.Fatalf("ReloadProxyCfg: %v", err)
	}
	body := f.lastBody()
	if !strings.Contains(body, "header_up X-Aiploy-Proxy-Generation \""+p.Generation+"\"") ||
		strings.Contains(body, "client_auth") {
		t.Fatalf("the overlay did not win over the caller's snapshot\n%s", body)
	}
	if _, err := os.Stat(f.cfg.CaddyConfigPath); !os.IsNotExist(err) {
		t.Fatalf("ReloadProxyCfg persisted the pending render: %v", err)
	}
}

// TestGuardedSwitchConcurrentReloads: two concurrent route refreshes do
// not interleave (the fake admin records begin/end per load; the events
// must alternate).
func TestGuardedSwitchConcurrentReloads(t *testing.T) {
	f := newGuardedFixture(t, map[string]string{"mtls_mode": "optional"})
	if _, err := f.set.StartSwitch(map[string]string{"acme_email": "ops@example.com"}, 120, time.Now().UTC()); err != nil {
		t.Fatalf("StartSwitch: %v", err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := f.mgr.ReloadProxy(); err != nil {
				t.Errorf("concurrent ReloadProxy: %v", err)
			}
		}()
	}
	wg.Wait()
	f.mu.Lock()
	events := append([]string{}, f.events...)
	f.mu.Unlock()
	tail := events[len(events)-4:]
	if !reflect.DeepEqual(tail, []string{"begin", "end", "begin", "end"}) {
		t.Fatalf("the loads interleaved: %v", events)
	}
}
