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

// TestGuardedSwitchReloadProxyCfgOverlayWins: the blue-green switch reload
// renders from the CURRENT confirmed snapshot plus the pending overlay —
// never from the caller's (possibly stale) copy — and returns exactly that
// configuration.
func TestGuardedSwitchReloadProxyCfgOverlayWins(t *testing.T) {
	f := newGuardedFixture(t, map[string]string{"mtls_mode": "optional"})
	now := time.Now().UTC()

	p, err := f.set.StartSwitch(map[string]string{"mtls_mode": "off"}, 120, now)
	if err != nil {
		t.Fatalf("StartSwitch: %v", err)
	}
	// The caller's snapshot still carries optional; the render (confirmed
	// optional + overlay off) wins.
	caller := f.mgr.Cfg()
	if caller.MTLSMode != config.MTLSOptional {
		t.Fatalf("the caller's snapshot = %q, want optional", caller.MTLSMode)
	}
	used, err := f.mgr.ReloadProxyCfg(caller)
	if err != nil {
		t.Fatalf("ReloadProxyCfg: %v", err)
	}
	body := f.lastBody()
	if !strings.Contains(body, "header_up X-Aiploy-Proxy-Generation \""+p.Generation+"\"") ||
		strings.Contains(body, "client_auth") {
		t.Fatalf("the overlay did not win over the caller's snapshot\n%s", body)
	}
	if used.MTLSMode != config.MTLSOff {
		t.Fatalf("ReloadProxyCfg returned %q, want the rendered overlay (off)", used.MTLSMode)
	}
	if _, err := os.Stat(f.cfg.CaddyConfigPath); !os.IsNotExist(err) {
		t.Fatalf("ReloadProxyCfg persisted the pending render: %v", err)
	}
}

// TestGuardedSwitchSwitchRouteVerifiesConfirmedTLSMode (blocker
// regression): while a guarded switch is pending (internal → acme), a
// deployment's switchRoute holds the confirmed internal snapshot — but the
// reload renders (and Caddy runs) the acme overlay. The route verification
// must judge exactly the configuration the reload rendered and returned
// (`used`), not the caller's stale snapshot: with the stale internal
// configuration the verification would probe the internal CA while Caddy
// runs ACME. After the confirm the same wiring guarantees the verification
// sees the new tls_mode.
func TestGuardedSwitchSwitchRouteVerifiesConfirmedTLSMode(t *testing.T) {
	f := setupBlueGreen(t)
	f.seedSlotReady("shop", "dev", "a")
	set, err := settings.New(config.File{Config: f.cfg, Present: map[string]bool{}}, f.st, func(string) string { return "" })
	if err != nil {
		t.Fatalf("settings.New: %v", err)
	}
	f.mgr.UseSettings(set)

	now := time.Now().UTC()
	// The deployment's switchRoute reads this (confirmed internal).
	stale := f.mgr.Cfg()
	if stale.TLSMode != "internal" {
		t.Fatalf("the stale snapshot tls_mode = %q, want internal", stale.TLSMode)
	}
	if _, err := set.StartSwitch(map[string]string{"tls_mode": "acme", "acme_email": "ops@example.com"}, 120, now); err != nil {
		t.Fatalf("StartSwitch: %v", err)
	}

	// The route verification records the snapshot it judges.
	verified := make(chan config.Config, 1)
	oldVerify := verifyRoute
	verifyRoute = func(cfg config.Config, host, path string) error {
		verified <- cfg
		return nil
	}
	t.Cleanup(func() { verifyRoute = oldVerify })
	oldAttempts, oldDelay := verifyRouteAttempts, verifyRouteDelay
	verifyRouteAttempts, verifyRouteDelay = 1, time.Millisecond
	t.Cleanup(func() { verifyRouteAttempts, verifyRouteDelay = oldAttempts, oldDelay })

	if _, _, err := f.mgr.switchRoute("shop", "dev", "", 32768, "b", "shop.dev.guarded.example.com", "/"); err != nil {
		t.Fatalf("switchRoute: %v", err)
	}
	select {
	case got := <-verified:
		if got.TLSMode != "acme" {
			t.Fatalf("the route verification judged tls_mode %q, want the rendered acme (not the stale internal %q)", got.TLSMode, stale.TLSMode)
		}
	default:
		t.Fatal("the route verification was not called")
	}
	// During the window the file was never touched with the stale
	// configuration (the pending render is LoadOnly).
	if _, err := os.Stat(f.cfg.CaddyConfigPath); !os.IsNotExist(err) {
		t.Fatalf("the deployment's reload persisted during the pending window: %v", err)
	}
	// After the confirm the next switchRoute judges the new tls_mode as
	// well (the returned `used` snapshot is the confirmed one).
	p := f.mgr.Cfg() // reads the LIVE snapshot: acme (the stale one is gone)
	_ = p
	if _, err := set.Confirm(mustPendingGeneration(t, set), now.Add(time.Second)); err != nil {
		t.Fatalf("Confirm: %v", err)
	}
	if _, _, err := f.mgr.switchRoute("shop", "dev", "", 32769, "a", "shop.dev.guarded.example.com", "/"); err != nil {
		t.Fatalf("switchRoute after the confirm: %v", err)
	}
	select {
	case got := <-verified:
		if got.TLSMode != "acme" {
			t.Fatalf("after the confirm the verification judged tls_mode %q, want acme", got.TLSMode)
		}
	default:
		t.Fatal("the route verification was not called after the confirm")
	}
	data, err := os.ReadFile(f.cfg.CaddyConfigPath)
	if err != nil {
		t.Fatalf("reading the Caddyfile: %v", err)
	}
	if !strings.Contains(string(data), "email ops@example.com") {
		t.Fatalf("the persisted Caddyfile does not carry the confirmed ACME configuration\n%s", data)
	}
}

// mustPendingGeneration returns the generation of the pending switch (test
// helper).
func mustPendingGeneration(t *testing.T, set *settings.Manager) string {
	t.Helper()
	p := set.Pending()
	if p == nil {
		t.Fatal("no switch is pending")
	}
	return p.Generation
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
