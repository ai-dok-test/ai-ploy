package deploy

import (
	"context"
	"fmt"
	"log"
	mrand "math/rand"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"aiploy/internal/config"
	"aiploy/internal/store"
)

func randFloat() float64 { return mrand.Float64() }

// Phase 2: reconciliation for preview (HEAD of the default branch) and beta
// (newest tag matching v*-beta.*, by creation date).

func globPattern(pat string) *regexp.Regexp {
	parts := strings.Split(pat, "*")
	quoted := make([]string, len(parts))
	for i, p := range parts {
		quoted[i] = regexp.QuoteMeta(p)
	}
	return regexp.MustCompile("^" + strings.Join(quoted, ".*") + "$")
}

func (m *Manager) betaPattern(project, kind string) string {
	dir := m.checkoutDir(project, kind, "")
	if mf, err := m.loadManifest(dir); err == nil && mf.BetaTagPattern != "" {
		return mf.BetaTagPattern
	}
	return "v*-beta.*"
}

// DesiredFor determines the target ref and target SHA for preview/beta.
func (m *Manager) DesiredFor(project, kind string) (string, string, error) {
	proj, ok := m.st.ProjectByName(project)
	if !ok {
		return "", "", fmt.Errorf("project not found")
	}
	if err := m.ensureCheckout(project, kind, "", proj.RepoURL); err != nil {
		return "", "", err
	}
	dir := m.checkoutDir(project, kind, "")
	env := m.gitEnv(project)
	switch kind {
	case "preview":
		ref := proj.DefaultBranch
		sha, err := m.resolveRef(project, kind, "", ref)
		if err != nil {
			// resolveRef probiert origin/<ref> selbst; hier kommt der Fehler vom Repo.
			return "", "", err
		}
		return ref, sha, nil
	case "beta":
		pat := globPattern(m.betaPattern(project, kind))
		out, err := m.git(context.Background(), env, dir, "for-each-ref",
			"--format=%(refname:short)%09%(objectname)%09%(*objectname)%09%(creatordate:unix)",
			"refs/tags/")
		if err != nil {
			return "", "", fmt.Errorf("git for-each-ref: %v\n%s", err, out)
		}
		type cand struct {
			ref     string
			sha     string
			created int64
		}
		var cands []cand
		for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
			if line == "" {
				continue
			}
			f := strings.Split(line, "\t")
			if len(f) < 4 || !pat.MatchString(f[0]) {
				continue
			}
			sha := f[1]
			if f[2] != "" {
				sha = f[2] // annotierter Tag -> Commit
			}
			ts, _ := strconv.ParseInt(f[3], 10, 64)
			cands = append(cands, cand{ref: f[0], sha: sha, created: ts})
		}
		if len(cands) == 0 {
			return "", "", fmt.Errorf("no tag matching the beta pattern")
		}
		sort.Slice(cands, func(i, j int) bool { return cands[i].created > cands[j].created })
		return cands[0].ref, cands[0].sha, nil
	}
	return "", "", fmt.Errorf("no target state for %s", kind)
}

// ReleasesFor lists the stable tags of a project (spec 07 §4.2): the
// production checkout is fetched and the tags are resolved exactly like the
// beta reconciler resolves its tags — `git for-each-ref` over the fetched
// refs, annotated tags peeled to the commit, newest tag creation date
// first. The stable filter and the ordering live in the store package
// (store.ParseReleases) so they stay testable without git.
func (m *Manager) ReleasesFor(project string) ([]store.Release, error) {
	proj, ok := m.st.ProjectByName(project)
	if !ok {
		return nil, fmt.Errorf("project not found")
	}
	if err := m.ensureCheckout(project, "production", "", proj.RepoURL); err != nil {
		return nil, err
	}
	dir := m.checkoutDir(project, "production", "")
	out, err := m.git(context.Background(), m.gitEnv(project), dir, "for-each-ref",
		"--format="+store.TagRefFormat(), "refs/tags/")
	if err != nil {
		return nil, fmt.Errorf("git for-each-ref: %v\n%s", err, out)
	}
	return store.ParseReleases(out), nil
}

func (m *Manager) attemptsKey(envID, sha string) string { return envID + ":" + sha }

func (m *Manager) bumpAttempt(envID, sha string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.attempts == nil {
		m.attempts = map[string]int{}
	}
	m.attempts[m.attemptsKey(envID, sha)]++
	return m.attempts[m.attemptsKey(envID, sha)]
}

func (m *Manager) attemptCount(envID, sha string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.attempts == nil {
		return 0
	}
	return m.attempts[m.attemptsKey(envID, sha)]
}

// ReconcileEnv reconciles a preview or beta environment.
// Liefert (deploymentID, erstellt, fehler).
func (m *Manager) ReconcileEnv(project, kind string) (string, bool, error) {
	env, ok := m.st.EnvironmentByKind(project, kind)
	if !ok {
		return "", false, fmt.Errorf("environment not found")
	}
	if kind == "dev" {
		return "", false, fmt.Errorf("dev is not reconciled")
	}
	if kind == "production" {
		// Production is never reconciled (spec 07 §4.3): nothing is
		// deployed there without a promote or a rollback of the operator.
		return "", false, fmt.Errorf("production is never reconciled (use promote)")
	}
	desiredRef, desiredSHA, err := m.DesiredFor(project, kind)
	if err != nil {
		return "", false, err
	}
	// Pin: an unchanged target state keeps the environment pinned.
	if env.PinnedSHA != "" {
		if desiredSHA == env.DesiredSHA {
			env.DesiredRef = desiredRef
			env.DesiredSHA = desiredSHA
			_ = m.st.UpdateEnvironment(env)
			return "", false, nil
		}
		env.PinnedSHA = ""
	}
	env.DesiredRef = desiredRef
	env.DesiredSHA = desiredSHA
	_ = m.st.UpdateEnvironment(env)

	// Bereits auf dem target state?
	if env.CurrentDeploymentID != "" {
		if cur, ok := m.st.DeploymentByID(env.CurrentDeploymentID); ok && cur.SHA == desiredSHA && env.State == "ready" {
			return "", false, nil
		}
	}
	// Blocked: three failed attempts for the same SHA.
	if m.attemptCount(env.ID, desiredSHA) >= 3 {
		log.Printf("reconcile %s/%s: blocked for sha %s (3 failed attempts)", project, kind, desiredSHA)
		return "", false, nil
	}
	// An active deployment for this environment: it is kept when it already
	// targets the desired state, otherwise the new job replaces it.
	deps, _ := m.st.ListDeployments(project, kind, "", 100)
	active := false
	sameTarget := false
	for _, d := range deps {
		if d.State != stateQueued && d.State != stateRunning {
			continue
		}
		active = true
		if d.SHA == desiredSHA || (d.SHA == "" && d.Ref == desiredRef) {
			sameTarget = true
		}
	}
	if active && sameTarget {
		return "", false, nil
	}
	dep := store.Deployment{
		ID: store.RandID("dep_"), Project: project, Env: kind, Ref: desiredRef,
		Source: "reconciler", State: stateQueued, Phase: stateQueued,
	}
	if err := m.st.CreateDeployment(dep); err != nil {
		return "", false, err
	}
	// The new job replaces the deployments that are still active.
	if err := m.SupersedeOlder(project, kind, "", dep.ID); err != nil {
		return "", false, err
	}
	go m.RunDeployment(dep.ID)
	return dep.ID, true, nil
}

// ReconcileAll gleicht alle preview/beta-Environmenten ab (ein Durchlauf).
func (m *Manager) ReconcileAll() {
	envs, err := m.st.ListEnvironments()
	if err != nil {
		log.Printf("reconcile: listen: %v", err)
		return
	}
	for _, e := range envs {
		if e.Kind == "dev" || e.Kind == "production" {
			// dev deploys explicitly; production is never automatic
			// (spec 07 §4.3): only a promote or a rollback of the
			// operator deploys there.
			continue
		}
		if _, _, err := m.ReconcileEnv(e.Project, e.Kind); err != nil {
			log.Printf("reconcile %s/%s: %v", e.Project, e.Kind, err)
		}
	}
}

// StartReconciler starts the periodic check (interval with ±20% jitter).
// The signature keeps the start-up interval; when a settings manager is
// attached, reconcile_interval_sec from the snapshot wins per iteration.
func (m *Manager) StartReconciler(interval time.Duration) {
	go func() {
		last := time.Duration(0)
		for {
			if m.set != nil {
				live := m.reconcileInterval()
				if live != interval {
					intervalLoopLog("reconciler", last, live)
					interval = live
				}
				last = live
			}
			m.ReconcileAll()
			jitter := time.Duration(float64(interval) * 0.2 * (randFloat()*2 - 1))
			<-m.after(interval + jitter)
		}
	}()
}

// reconcileInterval returns the reconciler interval from the snapshot.
func (m *Manager) reconcileInterval() time.Duration {
	secs := m.Cfg().ReconcileIntervalSec
	if secs < config.MinReconcileIntervalSec {
		secs = config.DefaultReconcileIntervalSec
	}
	return time.Duration(secs) * time.Second
}
