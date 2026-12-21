package deploy

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// A fetch that starts while the clone of the same checkout is still running
// fails in the half-initialized repository ("fatal: mismatched algorithms:
// client sha1; server sha256", reproduced with git 2.47.3). The reconciler
// loop and a manual reconcile can hit this on a fresh environment, so the
// existence check and clone/fetch run under the lock of the checkout.
func TestEnsureCheckoutSerializesCloneAndFetch(t *testing.T) {
	f := setupPipeline(t)
	var mu sync.Mutex
	cloneDone := false
	violation := ""
	f.runner.setHook(func(ctx context.Context, c fakeCall) (string, error, bool) {
		if c.name != "git" || len(c.args) == 0 {
			return "", nil, false
		}
		switch c.args[0] {
		case "clone":
			// The real clone creates .git first and writes the rest afterwards.
			target := c.args[len(c.args)-1]
			if err := os.MkdirAll(filepath.Join(target, ".git"), 0o750); err != nil {
				return "", err, true
			}
			time.Sleep(200 * time.Millisecond)
			mu.Lock()
			cloneDone = true
			mu.Unlock()
			return "", nil, true
		case "fetch":
			mu.Lock()
			if !cloneDone {
				violation = "fetch started before the clone of the checkout had finished"
			}
			mu.Unlock()
			return "", nil, true
		}
		return "", nil, false
	})

	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i := range errs {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			errs[i] = f.mgr.ensureCheckout("shop", "beta", "", "https://example.com/shop.git")
		}(i)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("caller %d: %v", i, err)
		}
	}
	mu.Lock()
	v := violation
	mu.Unlock()
	if v != "" {
		t.Fatal(v)
	}
	clones, fetches := 0, 0
	f.runner.mu.Lock()
	for _, c := range f.runner.calls {
		if c.name == "git" && len(c.args) > 0 {
			switch c.args[0] {
			case "clone":
				clones++
			case "fetch":
				fetches++
			}
		}
	}
	f.runner.mu.Unlock()
	if clones != 1 {
		t.Errorf("clone commands = %d, want 1", clones)
	}
	// The caller that waited finds the checkout and updates it (two fetches).
	if fetches != 2 {
		t.Errorf("fetch commands = %d, want 2", fetches)
	}
}
