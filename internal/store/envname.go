package store

import (
	"fmt"
	"strings"

	"aiploy/internal/config"
)

// The identity of a branch environment.
//
// A project can have several dev environments at the same time: one per
// branch. The branch is part of the identity of an environment: the
// constraint of the table is (project, kind, branch), the empty branch is
// the default environment of a kind.
//
// The branch is also part of the name of everything that belongs to the
// environment: the work directory, the compose project, the URL. The slug is
// the name of the branch in those places: it is short, it only has
// characters that are safe in a URL, a directory name and a docker project
// name.

// BranchSlug is the name of a branch in a URL, a work directory and a
// compose project name: lower case, every run of characters outside
// [a-z0-9] becomes a single dash, leading and trailing dashes are removed,
// the result is cut to 40 characters.
//
// The empty string is returned for a branch without a usable name (the
// empty branch, or a branch that consists of forbidden characters only).
func BranchSlug(branch string) string {
	var b strings.Builder
	dash := false
	for _, r := range strings.ToLower(branch) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			dash = false
			continue
		}
		if !dash {
			b.WriteRune('-')
			dash = true
		}
	}
	slug := strings.Trim(b.String(), "-")
	if len(slug) > 40 {
		slug = strings.TrimRight(slug[:40], "-")
	}
	return slug
}

// ValidBranch checks a branch name. The rules are the rules of git for a
// reference name: no whitespace, no control characters and none of the
// characters that have a meaning in a reference.
//
// The empty branch is the default environment and is not checked here.
func ValidBranch(branch string) error {
	if branch == "" {
		return fmt.Errorf("branch must not be empty")
	}
	if len(branch) > 200 {
		return fmt.Errorf("branch must not be longer than 200 characters")
	}
	if strings.HasPrefix(branch, "-") {
		return fmt.Errorf("branch must not start with -")
	}
	for _, r := range branch {
		if r <= ' ' || r == 0x7f {
			return fmt.Errorf("branch must not contain whitespace or control characters")
		}
	}
	for _, bad := range []string{"..", "~", "^", ":", "?", "*", "[", "\\", "@{"} {
		if strings.Contains(branch, bad) {
			return fmt.Errorf("branch must not contain %q", bad)
		}
	}
	if strings.HasSuffix(branch, "/") || strings.HasSuffix(branch, ".") || strings.HasSuffix(branch, ".lock") {
		return fmt.Errorf("branch must not end with /, . or .lock")
	}
	return nil
}

// Slug is the name of the branch of the environment in URLs, work
// directories and compose project names. It is empty for the default
// environment of a kind.
func (e Environment) Slug() string { return BranchSlug(e.Branch) }

// URL is the public URL of the environment. A branch environment has its
// own URL: https://<project>.dev-<slug>.<domain>.
func (e Environment) URL(domain string) string {
	if e.Kind == "dev" && e.Branch != "" {
		return "https://" + e.Project + ".dev-" + e.Slug() + "." + domain
	}
	return config.EnvURL(e.Project, e.Kind, domain)
}

// Host is the host of the environment: the name the certificate of the
// platform is issued for.
func (e Environment) Host(domain string) string {
	if e.Kind == "dev" && e.Branch != "" {
		return e.Project + ".dev-" + e.Slug() + "." + domain
	}
	return config.EnvHost(e.Project, e.Kind, domain)
}
