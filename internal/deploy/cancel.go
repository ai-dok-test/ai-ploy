package deploy

import (
	"context"
	"errors"
	"sync"
	"time"

	"aiploy/internal/config"
	"aiploy/internal/store"
)

// The states of a deployment. A deployment is canceled while it is queued or
// running; a newer job replaces it with "superseded".
const (
	stateQueued     = "queued"
	stateRunning    = "running"
	stateSucceeded  = "succeeded"
	stateFailed     = "failed"
	stateCanceled   = "canceled"
	stateSuperseded = "superseded"
)

// The states of an environment.
const (
	envStateReady  = "ready"
	envStateFailed = "failed"
)

// ErrDeploymentNotFound is returned when a deployment does not exist. The API
// maps it to 404.
var ErrDeploymentNotFound = errors.New("deployment not found")

// ErrDeploymentNotCancelable is returned when a deployment is not in a
// cancelable state (already finished, or finished in the meantime). The API
// maps it to 409.
var ErrDeploymentNotCancelable = errors.New("deployment is not cancelable")

// nowStamp is the timestamp of the deployment records.
func nowStamp() string { return time.Now().UTC().Format(time.RFC3339) }

// cancelRegistry keeps the cancel function of every deployment that runs. It
// has its own mutex: the registry must never block the environment lock.
type cancelRegistry struct {
	mu  sync.Mutex
	fns map[string]context.CancelFunc
}

func newCancelRegistry() *cancelRegistry {
	return &cancelRegistry{fns: map[string]context.CancelFunc{}}
}

// register remembers the cancel function of a deployment.
func (r *cancelRegistry) register(id string, fn context.CancelFunc) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.fns[id] = fn
}

// unregister forgets the cancel function of a deployment.
func (r *cancelRegistry) unregister(id string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.fns, id)
}

// cancel stops the deployment with the given id. It reports whether a
// deployment was registered.
func (r *cancelRegistry) cancel(id string) bool {
	r.mu.Lock()
	fn, ok := r.fns[id]
	r.mu.Unlock()
	if ok {
		fn()
	}
	return ok
}

// CancelDeployment cancels a deployment that is queued or running.
//
// The state of the deployment becomes "canceled" (conditional write: a
// deployment that finished in the meantime is reported as a conflict) and the
// commands of the deployment are stopped. The pipeline then restores the
// environment and stops at the next phase boundary.
func (m *Manager) CancelDeployment(depID string) (store.Deployment, error) {
	dep, ok := m.st.DeploymentByID(depID)
	if !ok {
		return store.Deployment{}, ErrDeploymentNotFound
	}
	if dep.State != stateQueued && dep.State != stateRunning {
		return dep, ErrDeploymentNotCancelable
	}
	n, err := m.st.SetDeploymentState(depID, stateCanceled, nowStamp(), stateQueued, stateRunning)
	if err != nil {
		return dep, err
	}
	if n == 0 {
		// The deployment finished between the read and the write.
		cur, _ := m.st.DeploymentByID(depID)
		return cur, ErrDeploymentNotCancelable
	}
	m.cancels.cancel(depID)
	cur, _ := m.st.DeploymentByID(depID)
	return cur, nil
}

// SupersedeOlder marks every queued or running deployment of an environment
// except exceptID as "superseded" and stops their commands. The newer job
// takes over the environment.
func (m *Manager) SupersedeOlder(project, env, branch, exceptID string) error {
	deps, err := m.st.ListDeployments(project, env, branch, 100)
	if err != nil {
		return err
	}
	for _, d := range deps {
		if d.ID == exceptID {
			continue
		}
		if d.State != stateQueued && d.State != stateRunning {
			continue
		}
		n, err := m.st.SetDeploymentState(d.ID, stateSuperseded, nowStamp(), stateQueued, stateRunning)
		if err != nil {
			return err
		}
		if n > 0 {
			m.cancels.cancel(d.ID)
		}
	}
	return nil
}

// abortReason reads the state of a deployment and reports whether it was
// canceled or superseded. The state is the reason of the abort.
func (m *Manager) abortReason(depID string) (string, bool) {
	dep, ok := m.st.DeploymentByID(depID)
	if !ok {
		return "", false
	}
	switch dep.State {
	case stateCanceled, stateSuperseded:
		return dep.State, true
	}
	return "", false
}

// checkAbort reports whether the deployment was canceled or superseded. In
// that case the abort path runs and the pipeline must stop.
func (m *Manager) checkAbort(dep *store.Deployment, origEnv store.Environment, stackTouched bool, bg *bgContext) bool {
	if _, ok := m.abortReason(dep.ID); !ok {
		return false
	}
	m.abortDeployment(m.Cfg(), dep, origEnv, stackTouched, bg)
	return true
}

// abortDeployment is the path of a deployment that was canceled or
// superseded:
//
//   - the state written by the canceller is kept, only finished_at is added;
//   - the environment goes back to the state before the deployment;
//   - no attempt is counted and no automatic rollback is started;
//   - a canceled deployment that already changed the stack queues a rollback
//     to the last good state (a superseded deployment does not: the newer job
//     replaces the stack).
//
// The blue-green mode is different: the old slot is untouched and still
// serves the traffic. The new slot goes away, a route that was already
// switched goes back to the old slot and no rollback is queued — the old
// slot is the last good state.
func (m *Manager) abortDeployment(cfg config.Config, dep *store.Deployment, origEnv store.Environment, stackTouched bool, bg *bgContext) {
	reason, ok := m.abortReason(dep.ID)
	if !ok {
		return
	}
	_, _ = m.st.SetFinishedAtIfEmpty(dep.ID, nowStamp(), stateCanceled, stateSuperseded)
	if bg != nil && bg.enabled {
		m.abortBlueGreen(cfg, dep, origEnv, bg)
		if stackTouched {
			// Egress allowlist (phase C3): the serving slot ran under the
			// pre-health union during the deployment — after the slot
			// teardown it runs the old version, so the rules of the last
			// good deployment go back immediately.
			m.egressRestoreLastGood(cfg, &origEnv)
		}
		return
	}
	if origEnv.ID != "" {
		restored := origEnv
		if reason == stateCanceled && stackTouched && restored.State == envStateReady {
			// The stack was changed and the deployment was canceled: the
			// environment must not claim to be ready. The rollback to the
			// last good state below makes it ready again.
			restored.State = envStateFailed
		}
		// The restore only touches the columns of the pipeline and only
		// while the environment is still the one of this deployment. A
		// newer job or a destroy in the meantime wins.
		_, _ = m.st.RestoreEnvironmentIfDeploying(restored)
	}
	if stackTouched {
		// Egress allowlist (phase C3): the containers of the incoming
		// deployment run (half-started, in place) — their rules were
		// installed by the pre-health reconcile; reconcile so the members
		// stay fresh and the rules follow the running stack.
		m.egressReconcileEnvWith(cfg, &origEnv)
	}
	if reason == stateCanceled && stackTouched && dep.Env != "production" {
		// production is excluded (spec 07 §4.3): a canceled deployment
		// there only restores the columns — the operator decides about the
		// next promote or rollback, and the environment is never pinned to
		// a SHA that never ran.
		m.queueRollbackAfterCancel(dep)
	}
}

// abortBlueGreen is the abort path of a blue-green deployment: the old slot
// and the route stay untouched, the new slot goes away.
func (m *Manager) abortBlueGreen(cfg config.Config, dep *store.Deployment, origEnv store.Environment, bg *bgContext) {
	// A route that was already switched goes back to the old slot.
	if bg.switched {
		m.revertRoute(dep.Project, dep.Env, dep.Branch, origEnv.Port, origEnv.ActiveSlot)
	}
	// The new slot goes away.
	if bg.started {
		m.removeSlotContainers(dep.Project, dep.Env, dep.Branch, bg.slot)
		if bg.ownNetwork {
			m.removeSlotNetwork(dep.Project, dep.Env, dep.Branch, bg.slot)
		}
	}
	if origEnv.ID == "" {
		return
	}
	// The environment goes back to the state before the deployment. It stays
	// ready: the old slot serves the traffic.
	_, _ = m.st.RestoreEnvironmentIfDeploying(origEnv)
}

// queueRollbackAfterCancel starts a rollback to the last good state after a
// canceled deployment that already changed the stack.
func (m *Manager) queueRollbackAfterCancel(dep *store.Deployment) {
	good, ok := m.st.LastGoodDeployment(dep.Project, dep.Env, dep.Branch)
	if !ok || good.ID == dep.ID {
		return
	}
	m.startRollbackToLastGood(dep.Project, dep.Env, dep.Branch, "cancel")
}

// startRollbackToLastGood starts a rollback to the last good state of an
// environment.
//
// It creates a deployment with source "rollback" that targets the ref, the
// SHA and the image references of the last good deployment, and starts it.
// The returned id is the id of the new deployment, the second return value
// reports whether a deployment was started.
//
// This is the single code path of every rollback: the cancel path, the
// reconciler path and the runtime monitor use it. The caller keeps the
// conditions of its own path (the kind of the environment, the deployment
// that failed, ...).
func (m *Manager) startRollbackToLastGood(project, kind, branch, triggeredBy string) (string, bool) {
	if kind == "production" {
		// Production is never rolled back automatically (spec 07 §4.3):
		// every caller (pipeline failure, monitor, cancel) checks the kind
		// itself; this keeps the invariant if a future caller forgets it.
		// The operator rolls production back over the API.
		return "", false
	}
	good, ok := m.st.LastGoodDeployment(project, kind, branch)
	if !ok {
		return "", false
	}
	rb := store.Deployment{
		ID: store.RandID("dep_"), Project: project, Env: kind, Branch: branch,
		Ref: good.Ref, SHA: good.SHA, Source: "rollback",
		State: stateQueued, Phase: stateQueued, ImageRefs: good.ImageRefs,
		TriggeredBy: triggeredBy,
	}
	if err := m.st.CreateDeployment(rb); err != nil {
		return "", false
	}
	m.pinRollbackTarget(project, kind, branch, good.SHA)
	go m.RunDeployment(rb.ID)
	return rb.ID, true
}

// pinRollbackTarget pins a preview or beta environment to the target of a
// rollback, like the manual rollback of the API does.
//
// Without the pin the reconciler would supersede the rollback (or redeploy
// the desired state right after it): the desired state is by definition a
// different commit than the last good one. The pin holds until the desired
// state changes, exactly as for a manual rollback.
func (m *Manager) pinRollbackTarget(project, kind, branch, sha string) {
	if kind != "preview" && kind != "beta" {
		return
	}
	env, ok := m.st.EnvironmentByBranch(project, kind, branch)
	if !ok {
		return
	}
	env.PinnedSHA = sha
	if dRef, dSHA, err := m.DesiredFor(project, kind); err == nil {
		env.DesiredRef = dRef
		env.DesiredSHA = dSHA
	}
	_ = m.st.UpdateEnvironment(env)
}
