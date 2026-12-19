package deploy

import (
	"fmt"
	"log"
	mrand "math/rand"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"aiploy/internal/store"
)

func randFloat() float64 { return mrand.Float64() }

// Phase 2: Reconciliation für preview (HEAD des Default-Branch) und beta
// (neuester Tag auf dem Muster v*-beta.*, nach Erstellungsdatum).

func globPattern(pat string) *regexp.Regexp {
	parts := strings.Split(pat, "*")
	quoted := make([]string, len(parts))
	for i, p := range parts {
		quoted[i] = regexp.QuoteMeta(p)
	}
	return regexp.MustCompile("^" + strings.Join(quoted, ".*") + "$")
}

func (m *Manager) betaPattern(project, kind string) string {
	dir := m.checkoutDir(project, kind)
	if mf, err := m.loadManifest(dir); err == nil && mf.BetaTagPattern != "" {
		return mf.BetaTagPattern
	}
	return "v*-beta.*"
}

// DesiredFor ermittelt Soll-Ref und Soll-SHA für preview/beta.
func (m *Manager) DesiredFor(project, kind string) (string, string, error) {
	proj, ok := m.st.ProjectByName(project)
	if !ok {
		return "", "", fmt.Errorf("projekt nicht gefunden")
	}
	if err := m.ensureCheckout(project, kind, proj.RepoURL); err != nil {
		return "", "", err
	}
	dir := m.checkoutDir(project, kind)
	env := m.gitEnv(project)
	switch kind {
	case "preview":
		ref := proj.DefaultBranch
		sha, err := m.resolveRef(project, kind, ref)
		if err != nil {
			// resolveRef probiert origin/<ref> selbst; hier kommt der Fehler vom Repo.
			return "", "", err
		}
		return ref, sha, nil
	case "beta":
		pat := globPattern(m.betaPattern(project, kind))
		out, err := runCmd(env, dir, "git", "for-each-ref",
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
			return "", "", fmt.Errorf("kein Tag auf dem Beta-Muster")
		}
		sort.Slice(cands, func(i, j int) bool { return cands[i].created > cands[j].created })
		return cands[0].ref, cands[0].sha, nil
	}
	return "", "", fmt.Errorf("kein Soll-Stand für %s", kind)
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

// ReconcileEnv gleicht eine preview- oder beta-Umgebung ab.
// Liefert (deploymentID, erstellt, fehler).
func (m *Manager) ReconcileEnv(project, kind string) (string, bool, error) {
	env, ok := m.st.EnvironmentByKind(project, kind)
	if !ok {
		return "", false, fmt.Errorf("umgebung nicht gefunden")
	}
	if kind == "dev" {
		return "", false, fmt.Errorf("dev wird nicht abgeglichen")
	}
	desiredRef, desiredSHA, err := m.DesiredFor(project, kind)
	if err != nil {
		return "", false, err
	}
	// Pin: unveränderter Soll-Stand lässt die Umgebung gepinnt.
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

	// Bereits auf dem Soll-Stand?
	if env.CurrentDeploymentID != "" {
		if cur, ok := m.st.DeploymentByID(env.CurrentDeploymentID); ok && cur.SHA == desiredSHA && env.State == "ready" {
			return "", false, nil
		}
	}
	// Blockiert: drei Fehlversuche für denselben SHA.
	if m.attemptCount(env.ID, desiredSHA) >= 3 {
		log.Printf("reconcile %s/%s: blockiert für sha %s (3 Fehlversuche)", project, kind, desiredSHA)
		return "", false, nil
	}
	// Läuft bereits ein Deployment für diese Umgebung?
	deps, _ := m.st.ListDeployments(project, kind, 5)
	for _, d := range deps {
		if d.State == "queued" || d.State == "running" {
			return "", false, nil
		}
	}
	dep := store.Deployment{
		ID: store.RandID("dep_"), Project: project, Env: kind, Ref: desiredRef,
		Source: "reconciler", State: "queued", Phase: "queued",
	}
	if err := m.st.CreateDeployment(dep); err != nil {
		return "", false, err
	}
	go m.RunDeployment(dep.ID)
	return dep.ID, true, nil
}

// ReconcileAll gleicht alle preview/beta-Umgebungen ab (ein Durchlauf).
func (m *Manager) ReconcileAll() {
	envs, err := m.st.ListEnvironments()
	if err != nil {
		log.Printf("reconcile: listen: %v", err)
		return
	}
	for _, e := range envs {
		if e.Kind == "dev" {
			continue
		}
		if _, _, err := m.ReconcileEnv(e.Project, e.Kind); err != nil {
			log.Printf("reconcile %s/%s: %v", e.Project, e.Kind, err)
		}
	}
}

// StartReconciler startet die periodische Prüfung (Intervall mit Jitter ±20 %).
func (m *Manager) StartReconciler(interval time.Duration) {
	go func() {
		for {
			m.ReconcileAll()
			jitter := time.Duration(float64(interval) * 0.2 * (randFloat()*2 - 1))
			time.Sleep(interval + jitter)
		}
	}()
}
