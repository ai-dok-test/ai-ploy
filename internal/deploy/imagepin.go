package deploy

import (
	"context"
	"encoding/json"
	"log"
	"sort"
	"strings"
	"time"
)

// The images of a deployment are pinned to an immutable reference.
//
// The image reference of a service comes from the compose file of the agent
// ("postgres:16") and is mutable: a rollback that starts the stack with it
// resolves the tag again and deploys a NEWER build of the same tag (after a
// "docker image prune" even a different one). The specification
// (docs/spec/04-deployments.md, "Override" and "Rollback") therefore wants
// the images to be resolved to their digest on the first deployment and
// pinned, so that a rollback restores the last good version.
//
// A pulled image has RepoDigests: the digest of the image is used
// ("<repository>@sha256:<digest>"). A locally built image has no digest: the
// ID of the image is used ("sha256:<id>"), which is immutable as well.
//
// A resolution that fails keeps the mutable tag: a successful deployment
// must never fail because of the resolution. The rollback then fails
// loudly (it starts the stack with "pull_policy: never" and the pinned
// image is not available) instead of deploying a newer build silently.

// imageResolveTimeout limits the time of the inspect calls of the
// resolution: a hanging Docker must not hang the deployment.
const imageResolveTimeout = 15 * time.Second

// resolveImageReference resolves an image reference to an immutable one.
//
// It returns an empty string when the reference cannot be resolved (the
// image is unknown, the Docker daemon does not answer, ...). A reference
// that carries a digest already is immutable and is returned unchanged.
func (m *Manager) resolveImageReference(ctx context.Context, image string) string {
	image = strings.TrimSpace(image)
	if image == "" {
		return ""
	}
	if strings.Contains(image, "@") {
		// Already pinned to a digest.
		return image
	}
	if digest := m.imageDigest(ctx, image); digest != "" && m.imageResolvesLocal(ctx, digest) {
		return digest
	}
	// A locally built image has no manifest digest: the ID of the image
	// addresses the image itself and is immutable. It is only used when it
	// really resolves in the local store.
	if id := m.imageID(ctx, image); id != "" && m.imageResolvesLocal(ctx, id) {
		return id
	}
	return ""
}

// imageResolvesLocal reports whether the reference addresses an image in the
// local store.
//
// The check matters for the digest of a LOCALLY BUILT image: Docker reports
// a "RepoDigest" for it, but the digest is no manifest of the local store —
// a reference "<repo>@sha256:<digest>" of it cannot be resolved ("No such
// image"). Only a reference that really resolves may be stored.
func (m *Manager) imageResolvesLocal(ctx context.Context, ref string) bool {
	out, err := m.inspectImage(ctx, "{{.Id}}", ref)
	if err != nil {
		return false
	}
	return strings.HasPrefix(strings.TrimSpace(out), "sha256:")
}

// imageDigest returns the digest reference of a pulled image
// ("<repository>@sha256:<digest>").
//
// An image can carry the digests of several repositories (an image that was
// re-tagged): the digest of the repository of the reference is used. When no
// digest belongs to the repository of the reference, the digests of the
// other repositories would pull another image — the ID of the image is used
// instead (it is immutable and local).
func (m *Manager) imageDigest(ctx context.Context, image string) string {
	out, err := m.inspectImage(ctx, "{{json .RepoDigests}}", image)
	if err != nil {
		return ""
	}
	var digests []string
	if err := json.Unmarshal([]byte(strings.TrimSpace(out)), &digests); err != nil {
		return ""
	}
	for _, d := range digests {
		d = strings.TrimSpace(d)
		if d == "" {
			continue
		}
		if sameImageRepository(image, d) {
			return d
		}
	}
	return ""
}

// imageID returns the ID of a local image ("sha256:<id>"). The ID is
// immutable: it addresses the image itself, not a tag of it.
func (m *Manager) imageID(ctx context.Context, image string) string {
	out, err := m.inspectImage(ctx, "{{.Id}}", image)
	if err != nil {
		return ""
	}
	id := strings.TrimSpace(out)
	if !strings.HasPrefix(id, "sha256:") {
		return ""
	}
	return id
}

// inspectImage reads a template of "docker image inspect" for an image.
func (m *Manager) inspectImage(ctx context.Context, format, image string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, imageResolveTimeout)
	defer cancel()
	return runCmdC(ctx, nil, "", "docker", "image", "inspect", "--format", format, image)
}

// pinImageReferences resolves the image references of a deployment to
// immutable references (the digest of a pulled image).
//
// The references are the ones of the rollback: it starts the stack with
// them and with "pull_policy: never", so the last good version is restored
// and not a newer build of the same tag.
//
// The LOCALLY BUILT images keep their tag: the tag carries the commit SHA
// ("<project>-<env>-<service>:<sha>") and is immutable enough, and the
// digest of a locally built image is no manifest digest — a reference
// "<repo>@sha256:<digest>" of it cannot be resolved by Docker ("No such
// image"). The rollback starts such a service with its tag and without a
// pull: the local image is used, a missing one fails the rollback loudly.
//
// A reference that cannot be resolved keeps its tag: the resolution never
// fails a deployment.
func (m *Manager) pinImageReferences(depID string, ctx context.Context, imageRefs map[string]string, built map[string]bool) {
	for _, name := range sortedRefNames(imageRefs) {
		ref := imageRefs[name]
		if ref == "" {
			continue
		}
		if built != nil && built[name] {
			// A locally built image: the tag with the commit SHA stays.
			continue
		}
		pinned := m.resolveImageReference(ctx, ref)
		if pinned == "" {
			log.Printf("deployment %s: the image %s of the service %s could not be resolved to an immutable reference: the tag is kept",
				depID, ref, name)
			continue
		}
		if pinned != ref {
			log.Printf("deployment %s: the image %s of the service %s is pinned to %s", depID, ref, name, pinned)
		}
		imageRefs[name] = pinned
	}
}

// sortedRefNames returns the names of the services of an image reference
// map in a stable order.
func sortedRefNames(refs map[string]string) []string {
	names := make([]string, 0, len(refs))
	for name := range refs {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// imageRepository returns the repository of an image reference
// ("postgres:16" -> "postgres", "registry.example.com:5000/app:1" ->
// "registry.example.com:5000/app", "postgres@sha256:..." -> "postgres").
func imageRepository(ref string) string {
	name := strings.TrimSpace(ref)
	if i := strings.Index(name, "@"); i >= 0 {
		name = name[:i]
	}
	// The tag is separated by the last colon that is not part of a registry
	// with a port ("registry.example.com:5000/app:1").
	if i := strings.LastIndex(name, ":"); i >= 0 && !strings.Contains(name[i+1:], "/") {
		name = name[:i]
	}
	return name
}

// normalizeImageRepository normalizes a repository for the comparison: the
// implicit registry of Docker Hub and the implicit "library" namespace of
// the official images are added, so that "postgres" and
// "docker.io/library/postgres" are the same repository.
func normalizeImageRepository(repo string) string {
	repo = strings.TrimSuffix(repo, "/")
	repo = strings.TrimPrefix(repo, "index.docker.io/")
	repo = strings.TrimPrefix(repo, "docker.io/")
	if !strings.Contains(repo, "/") {
		repo = "library/" + repo
	}
	return repo
}

// sameImageRepository reports whether two image references address the same
// repository.
func sameImageRepository(a, b string) bool {
	return normalizeImageRepository(imageRepository(a)) == normalizeImageRepository(imageRepository(b))
}
