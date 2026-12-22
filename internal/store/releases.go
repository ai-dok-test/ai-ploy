package store

// Stable tags and releases (phase D, spec 07 §4.2): production is rolled out
// from stable tags by the operator. This file holds the pure parts: the
// stable-tag rule, the parsing of the `git for-each-ref` output the deploy
// package fetches, and the project update behind PATCH /v1/projects/{p}.

import (
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// stableTagRE is the stable-tag rule of spec 07 §4.2: a "v", numbers and
// dots — no pre-release suffix (v1.2.3-beta.1 is a beta tag, never a
// production release) and no build metadata.
var stableTagRE = regexp.MustCompile(`^v[0-9]+(\.[0-9]+)*$`)

// IsStableTag reports whether the tag is a stable production release tag.
func IsStableTag(tag string) bool { return stableTagRE.MatchString(tag) }

// Release is one stable tag of a project: the tag, the commit it points to
// (annotated tags are peeled to the commit) and the tag creation date.
type Release struct {
	Tag       string `json:"tag"`
	SHA       string `json:"sha"`
	CreatedAt string `json:"created_at"`
}

// tagRefFormat is the `git for-each-ref` format the beta reconciler uses
// (see deploy.DesiredFor): refname, object name, peeled object name (empty
// for a lightweight tag) and the creation date as a unix timestamp, tab
// separated. ParseReleases mirrors that format exactly.
const tagRefFormat = "%(refname:short)%09%(objectname)%09%(*objectname)%09%(creatordate:unix)"

// TagRefFormat is the for-each-ref format the release listing is built on.
// The deploy package passes it to git so the parsing and the resolution of
// the tags can never drift apart.
func TagRefFormat() string { return tagRefFormat }

// ParseReleases parses the for-each-ref output, keeps the stable tags,
// peels annotated tags to their commit and sorts newest creation date
// first. Tags that do not match the stable rule (beta tags, plain versions
// without "v") are left out.
func ParseReleases(forEachRef string) []Release {
	type parsed struct {
		tag     string
		sha     string
		created int64
		// order keeps the input order for equal creation dates: the
		// output stays deterministic.
		order int
	}
	var all []parsed
	for i, line := range strings.Split(forEachRef, "\n") {
		line = strings.TrimSuffix(line, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		f := strings.Split(line, "\t")
		if len(f) < 4 {
			continue
		}
		tag := f[0]
		if !IsStableTag(tag) {
			continue
		}
		sha := f[1]
		if f[2] != "" {
			sha = f[2] // annotated tag -> the commit it points to
		}
		ts, err := strconv.ParseInt(f[3], 10, 64)
		if err != nil {
			continue
		}
		all = append(all, parsed{tag: tag, sha: sha, created: ts, order: i})
	}
	sort.SliceStable(all, func(i, j int) bool {
		if all[i].created != all[j].created {
			return all[i].created > all[j].created
		}
		return all[i].order < all[j].order
	})
	out := make([]Release, 0, len(all))
	for _, p := range all {
		out = append(out, Release{
			Tag:       p.tag,
			SHA:       p.sha,
			CreatedAt: time.Unix(p.created, 0).UTC().Format(time.RFC3339),
		})
	}
	return out
}

// UpdateProject persists the fields the operator edits over
// PATCH /v1/projects/{p} (spec 07 §4.2). The name is part of the identity
// of a project (work directories, compose projects, routes) and is never
// written here; the caller validates the fields as on create. It lives in
// this file because the PATCH extension of phase D is what needs it —
// before that, projects were only created and state-switched.
func (s *Store) UpdateProject(p Project) error {
	_, err := s.db.Exec(`UPDATE projects SET repo_url=?, default_branch=?, compose_path=? WHERE name=?`,
		p.RepoURL, p.DefaultBranch, p.ComposePath, p.Name)
	return err
}

// CountActiveClientCertificates counts the active (not revoked, not
// expired) client certificates of the platform — the precondition of a
// guarded switch to mtls_mode: required or exposure: public (spec 07
// §4.1.2): without an active certificate the browser's own confirmation
// could never arrive.
func (s *Store) CountActiveClientCertificates(now string) (int, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM client_certs WHERE revoked_at='' AND (not_after='' OR not_after > ?)`, now).Scan(&n)
	if err != nil {
		return 0, err
	}
	return n, nil
}
