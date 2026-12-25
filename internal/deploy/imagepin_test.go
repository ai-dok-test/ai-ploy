package deploy

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"aiploy/internal/store"
)

// The images of a deployment are pinned to an immutable reference: a pulled
// image to its digest, a locally built image to its ID. The rollback starts
// the stack with the pinned references and with "pull_policy: never", so the
// last good version is restored and not a newer build of the same tag.

// pinCompose is a compose file with a built service and two image based
// services. It passes the policy validator (no ports, no privileged, the
// build context is inside the repository).
const pinCompose = `services:
  web:
    build: .
    image: nginx:1.25
  db:
    image: postgres:16
  cache:
    image: redis:7
`

// pinResolvedConfig is the resolved configuration of pinCompose.
const pinResolvedConfig = `{"services":{
"web":{"image":"nginx:1.25","build":{"context":"."},"deploy":{"resources":{"limits":{"memory":"512m","cpus":"1"}}}},
"db":{"image":"postgres:16","deploy":{"resources":{"limits":{"memory":"512m","cpus":"1"}}}},
"cache":{"image":"redis:7","deploy":{"resources":{"limits":{"memory":"512m","cpus":"1"}}}}}}`

// The digest of the pulled image of the database and the ID of the locally
// built image of the web service.
const (
	postgresDigest = "docker.io/library/postgres@sha256:1111111111111111111111111111111111111111111111111111111111111111"
	builtImageID   = "sha256:2222222222222222222222222222222222222222222222222222222222222222"
)

// seedPinStack seeds a project with the stack of pinCompose.
func seedPinStack(f *pipelineFixture, project, kind string) store.Environment {
	f.t.Helper()
	env := f.seed(project, kind, "creating")
	repoDir := f.mgr.checkoutDir(project, kind, "")
	if err := os.WriteFile(filepath.Join(repoDir, "compose.yaml"), []byte(pinCompose), 0o600); err != nil {
		f.t.Fatalf("write compose.yaml: %v", err)
	}
	f.runner.setResolvedConfig(pinResolvedConfig)
	return env
}

// readOverride reads a generated override file.
func readOverride(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read override: %v", err)
	}
	return string(data)
}

// deploymentRefs returns the image references of a deployment.
func deploymentRefs(t *testing.T, d store.Deployment) map[string]string {
	t.Helper()
	refs := map[string]string{}
	if err := json.Unmarshal([]byte(d.ImageRefs), &refs); err != nil {
		t.Fatalf("parse the image references %q: %v", d.ImageRefs, err)
	}
	return refs
}

// A successful deployment stores the immutable references of its images: the
// digest of a pulled image; the locally built images keep their tag with the
// commit SHA (their digest is no manifest digest and could not be resolved
// by Docker).
func TestDeploymentStoresPinnedImageReferences(t *testing.T) {
	f := setupPipeline(t)
	seedPinStack(f, "shop", "dev")
	// The pulled image of the database has a digest.
	f.runner.setImageDigests("postgres:16", []string{postgresDigest})
	// The locally built image: Docker reports a "RepoDigest" for it, but it
	// is no manifest of the local store — the reference
	// "<repo>@sha256:<digest>" cannot be resolved ("No such image"). The tag
	// with the commit SHA stays.
	f.runner.setImageIDs("aiploy-shop-dev-web:0123456789ab", builtImageID)
	f.runner.setImageDigests("aiploy-shop-dev-web:0123456789ab", []string{"aiploy-shop-dev-web@sha256:2222222222222222222222222222222222222222222222222222222222222222"})
	dep := f.newDeployment("shop", "dev", "main", "agent")

	f.mgr.RunDeployment(dep.ID)

	d := f.deployment(dep.ID)
	if d.State != stateSucceeded {
		t.Fatalf("state = %q, want succeeded (error: %s / %s)", d.State, d.ErrorCode, d.ErrorMessage)
	}
	refs := deploymentRefs(t, d)
	if got := refs["db"]; got != postgresDigest {
		t.Errorf("the reference of the database = %q, want %q (the digest)", got, postgresDigest)
	}
	// The locally built image keeps its tag (the tag carries the commit
	// SHA): the digest of a locally built image is no manifest digest and
	// could not be resolved by Docker ("No such image").
	if got := refs["web"]; got != "aiploy-shop-dev-web:0123456789ab" {
		t.Errorf("the reference of the web service = %q, want the tag with the commit SHA", got)
	}
}

// A resolution that fails does not fail the deployment: the tag is kept.
func TestFailedImageResolutionDoesNotFailDeployment(t *testing.T) {
	f := setupPipeline(t)
	seedPinStack(f, "shop", "dev")
	// The fake answers nothing for "docker image inspect".
	dep := f.newDeployment("shop", "dev", "main", "agent")

	f.mgr.RunDeployment(dep.ID)

	d := f.deployment(dep.ID)
	if d.State != stateSucceeded {
		t.Fatalf("state = %q, want succeeded (a failed resolution must not fail the deployment: %s / %s)",
			d.State, d.ErrorCode, d.ErrorMessage)
	}
	refs := deploymentRefs(t, d)
	if got := refs["db"]; got != "postgres:16" {
		t.Errorf("the reference of the database = %q, want the tag (the resolution failed)", got)
	}
	if got := refs["web"]; got != "aiploy-shop-dev-web:0123456789ab" {
		t.Errorf("the reference of the web service = %q, want the tag (the resolution failed)", got)
	}
}

// The rollback writes the stored (pinned) references and "pull_policy:
// never" into its override; a normal deployment pins nothing (the first pull
// must not be skipped).
func TestRollbackOverridePinsImages(t *testing.T) {
	f := setupPipeline(t)
	seedPinStack(f, "shop", "dev")
	overridePath := baseOverridePath(f.cfg, "shop", "dev", "")

	// A normal deployment: the override pins nothing.
	normal := f.newDeployment("shop", "dev", "main", "agent")
	f.mgr.RunDeployment(normal.ID)
	if d := f.deployment(normal.ID); d.State != stateSucceeded {
		t.Fatalf("state = %q, want succeeded (error: %s / %s)", d.State, d.ErrorCode, d.ErrorMessage)
	}
	override := readOverride(t, overridePath)
	if strings.Contains(override, "pull_policy") {
		t.Errorf("the override of a normal deployment must not pin the images:\n%s", override)
	}

	// The rollback: the stored references and "pull_policy: never".
	rb := f.newDeployment("shop", "dev", "main", "rollback")
	rb.SHA = f.runner.sha
	rb.ImageRefs = `{"web":"` + builtImageID + `","db":"` + postgresDigest + `"}`
	if err := f.st.UpdateDeployment(rb); err != nil {
		t.Fatalf("update deployment: %v", err)
	}
	f.mgr.RunDeployment(rb.ID)
	d := f.deployment(rb.ID)
	if d.State != stateSucceeded {
		t.Fatalf("state = %q, want succeeded (error: %s / %s)", d.State, d.ErrorCode, d.ErrorMessage)
	}
	override = readOverride(t, overridePath)
	if !strings.Contains(override, "image: "+builtImageID) {
		t.Errorf("the override of the rollback does not carry the pinned reference:\n%s", override)
	}
	if !strings.Contains(override, "image: "+postgresDigest) {
		t.Errorf("the override of the rollback does not carry the pinned reference:\n%s", override)
	}
	if !strings.Contains(override, "pull_policy: never") {
		t.Errorf("the override of the rollback does not pin the images:\n%s", override)
	}
	// The rollback keeps the stored references: they are not resolved
	// again (a resolution that fails must not replace a pinned reference
	// with a tag).
	refs := deploymentRefs(t, d)
	if got := refs["web"]; got != builtImageID {
		t.Errorf("the reference of the web service = %q, want the pinned reference %q", got, builtImageID)
	}
	if got := refs["db"]; got != postgresDigest {
		t.Errorf("the reference of the database = %q, want the pinned reference %q", got, postgresDigest)
	}
}

// The resolution of a reference: the digest of the repository of the image,
// the ID of the image when no digest belongs to it.
func TestResolveImageReference(t *testing.T) {
	f := setupPipeline(t)
	f.runner.setImageDigests("postgres:16", []string{postgresDigest})

	if got := f.mgr.resolveImageReference(context.Background(), "postgres:16"); got != postgresDigest {
		t.Errorf("resolveImageReference = %q, want %q", got, postgresDigest)
	}
	// A reference with a digest is immutable already.
	if got := f.mgr.resolveImageReference(context.Background(), "postgres@sha256:abc"); got != "postgres@sha256:abc" {
		t.Errorf("resolveImageReference = %q, want the reference unchanged", got)
	}
	// The digest of another repository would pull another image: the ID of
	// the image is used instead.
	f.runner.setImageDigests("myapp:1", []string{postgresDigest})
	f.runner.setImageIDs("myapp:1", builtImageID)
	if got := f.mgr.resolveImageReference(context.Background(), "myapp:1"); got != builtImageID {
		t.Errorf("resolveImageReference = %q, want the image ID %q", got, builtImageID)
	}
	// A digest that does not resolve in the local store is not used: the
	// tag stays (the reference of a locally built image is such a case —
	// Docker reports a "RepoDigest" for it, but it is no manifest digest
	// and the reference cannot be resolved: "No such image").
	f.runner.setImageDigests("local:1", []string{"local@sha256:3333333333333333333333333333333333333333333333333333333333333333"})
	f.runner.setImageIDs("local:1", "sha256:3333333333333333333333333333333333333333333333333333333333333333")
	f.runner.setImageDigests("other:1", []string{"other@sha256:4444444444444444444444444444444444444444444444444444444444444444"})
	f.runner.setImageIDs("other:1", "sha256:4444444444444444444444444444444444444444444444444444444444444444")
	if got := f.mgr.resolveImageReference(context.Background(), "other:1"); got != "sha256:4444444444444444444444444444444444444444444444444444444444444444" {
		t.Errorf("resolveImageReference = %q, want the image ID (the digest does not resolve locally)", got)
	}
	// Nothing to resolve: the empty string (the caller keeps the tag).
	if got := f.mgr.resolveImageReference(context.Background(), "redis:7"); got != "" {
		t.Errorf("resolveImageReference = %q, want the empty string", got)
	}
}

// The repositories of two image references are compared with the implicit
// registry and the implicit namespace of Docker Hub.
func TestSameImageRepository(t *testing.T) {
	cases := []struct {
		a, b string
		want bool
	}{
		{"postgres:16", "docker.io/library/postgres@sha256:abc", true},
		{"postgres", "index.docker.io/library/postgres", true},
		{"registry.example.com:5000/app:1", "registry.example.com:5000/app@sha256:abc", true},
		{"postgres:16", "redis:7", false},
		{"myapp:1", "docker.io/library/postgres@sha256:abc", false},
	}
	for _, c := range cases {
		if got := sameImageRepository(c.a, c.b); got != c.want {
			t.Errorf("sameImageRepository(%q, %q) = %v, want %v", c.a, c.b, got, c.want)
		}
	}
}

// The rollback of a blue-green environment pins the images in the override of
// the slot as well: the slot starts the web service with the stored
// reference.
func TestBlueGreenRollbackPinsSlotImages(t *testing.T) {
	f := setupBlueGreen(t)
	f.seedReady("shop", "dev")
	rb := f.newDeployment("shop", "dev", "main", "rollback")
	rb.SHA = f.runner.sha
	rb.ImageRefs = `{"web":"` + builtImageID + `","db":"` + postgresDigest + `"}`
	if err := f.st.UpdateDeployment(rb); err != nil {
		t.Fatalf("update deployment: %v", err)
	}

	f.mgr.RunDeployment(rb.ID)

	d := f.deployment(rb.ID)
	if d.State != stateSucceeded {
		t.Fatalf("state = %q, want succeeded (error: %s / %s)", d.State, d.ErrorCode, d.ErrorMessage)
	}
	// The override of the slot carries the pinned reference of the web
	// service and the pull policy.
	slot := f.overrideFile("shop", "dev", "override.a.generated.yaml")
	if !strings.Contains(slot, "image: "+builtImageID) {
		t.Errorf("the override of the slot does not carry the pinned reference:\n%s", slot)
	}
	if !strings.Contains(slot, "pull_policy: never") {
		t.Errorf("the override of the slot does not pin the images:\n%s", slot)
	}
	// The override of the base stack pins the images of the other services
	// too.
	base := f.overrideFile("shop", "dev", "override.generated.yaml")
	if !strings.Contains(base, "image: "+postgresDigest) {
		t.Errorf("the override of the base stack does not carry the pinned reference:\n%s", base)
	}
	if !strings.Contains(base, "pull_policy: never") {
		t.Errorf("the override of the base stack does not pin the images:\n%s", base)
	}
}
