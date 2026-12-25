package deploy

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The tags of the origin are the truth: they select the beta and the
// production version (spec 04, "Fetch"). A tag that was moved in the origin
// must be updated in the checkout — without the force git refuses it
// ("would clobber existing tag"), the fetch fails and the environment stays
// broken with "repo_unreadable" until somebody deletes the checkout.
//
// The live run on test-03 found it: the E2E suites recreate their
// repository from scratch, the tag of the previous run keeps a different
// object in the checkout of the platform, and the fetch refused it.
func TestFetchForcesTheTagsOfTheOrigin(t *testing.T) {
	f := setupPipeline(t)
	proj := f.seed("shop", "dev", "creating")
	repoDir := f.mgr.checkoutDir("shop", "dev", "")
	if err := os.MkdirAll(filepath.Join(repoDir, ".git"), 0o750); err != nil {
		t.Fatalf("prepare the checkout: %v", err)
	}

	if err := f.mgr.ensureCheckoutCtx(context.Background(), "shop", "dev", "", "https://example.invalid/shop.git"); err != nil {
		t.Fatalf("ensureCheckout: %v", err)
	}

	var fetchArgs []string
	for _, c := range f.runner.snapshot() {
		if c.name == "git" && len(c.args) > 0 && c.args[0] == "fetch" {
			fetchArgs = c.args
			break
		}
	}
	if len(fetchArgs) == 0 {
		t.Fatalf("no fetch command was recorded")
	}
	joined := strings.Join(fetchArgs, " ")
	if !strings.Contains(joined, "--force") {
		t.Errorf("the fetch does not force the update: %s", joined)
	}
	if !strings.Contains(joined, "refs/tags/*:refs/tags/*") {
		t.Errorf("the fetch does not update the tags of the origin: %s", joined)
	}
	_ = proj
}
