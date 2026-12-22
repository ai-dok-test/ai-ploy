package deploy

// The blue-green switch under the live configuration (phase D repair): the
// route verification branches on the guarded tls_mode, so it must use the
// snapshot — after a confirmed switch to ACME a verification against the
// start-up copy would probe the internal CA and fail.

import (
	"strings"
	"sync"
	"testing"
	"time"

	"aiploy/internal/config"
	"aiploy/internal/settings"
)

// switchRoute passes the snapshot configuration (tls_mode acme after a
// confirmed guarded switch) to the route verifier, not the start-up copy.
func TestSwitchRouteVerifiesWithSnapshotTLSMode(t *testing.T) {
	f := setupPipeline(t)
	t.Setenv("AIPLOY_BLUE_GREEN", "true")
	t.Setenv("AIPLOY_BG_DRAIN_SEC", "0")
	startFakeCaddy(t, f.cfg.CaddyAdminSock)

	// The confirmed switch sits in the database: acme plus the required
	// acme_email (the whole-layer validation of settings.New accepts the
	// combination).
	if err := f.st.SetSettings(map[string]string{
		"tls_mode":   "acme",
		"acme_email": "ops@example.com",
	}); err != nil {
		t.Fatalf("SetSettings: %v", err)
	}
	set, err := settings.New(config.File{Config: f.cfg, Present: map[string]bool{}}, f.st, func(string) string { return "" })
	if err != nil {
		t.Fatalf("settings.New: %v", err)
	}
	f.mgr.UseSettings(set)
	if cfg := f.mgr.Cfg(); cfg.TLSMode != "acme" {
		t.Fatalf("snapshot tls_mode = %q, want acme", cfg.TLSMode)
	}

	var mu sync.Mutex
	var seen []string
	old := verifyRoute
	verifyRoute = func(cfg config.Config, host, path string) error {
		mu.Lock()
		seen = append(seen, cfg.TLSMode)
		mu.Unlock()
		return nil
	}
	t.Cleanup(func() { verifyRoute = old })
	oldAttempts, oldDelay := verifyRouteAttempts, verifyRouteDelay
	verifyRouteAttempts, verifyRouteDelay = 1, time.Millisecond
	t.Cleanup(func() { verifyRouteAttempts, verifyRouteDelay = oldAttempts, oldDelay })

	env := f.seed("shop", "dev", envStateReady)
	if _, _, err := f.mgr.switchRoute("shop", "dev", "", f.health.port(), slotA, env.Host(f.cfg.Domain), "/"); err != nil {
		t.Fatalf("switchRoute: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(seen) == 0 {
		t.Fatal("the verifier was not called")
	}
	if !strings.Contains(strings.Join(seen, ","), "acme") {
		t.Errorf("verifier saw tls modes %v, want the snapshot's acme (the start-up copy is internal)", seen)
	}
}
