package deploy

import (
	"log"
)

// RecoverOrphanedDeployments reconciles the deployments a previous process
// left behind at startup:
//
//   - a deployment in state "running" lost its goroutine with the process:
//     it is marked failed (error code "interrupted"), and an environment
//     that this deployment held in "deploying" goes back to its last good
//     state ("ready" when it still has a current deployment, otherwise
//     "failed");
//   - a deployment in state "queued" never started: its id is returned, so
//     the caller can start it again.
//
// It must run before the reconciler and the loops start, while this process
// has not created deployments of its own yet.
func (m *Manager) RecoverOrphanedDeployments() ([]string, error) {
	running, err := m.st.ListDeploymentsByState(stateRunning)
	if err != nil {
		return nil, err
	}
	for _, dep := range running {
		n, err := m.st.FailInterruptedDeployment(dep.ID, nowStamp())
		if err != nil {
			return nil, err
		}
		if n == 0 {
			continue
		}
		log.Printf("startup recovery: deployment %s (%s/%s) was running when the previous process ended: marked failed (interrupted)",
			dep.ID, dep.Project, dep.Env)
		if env, ok := m.st.EnvironmentByBranch(dep.Project, dep.Env, dep.Branch); ok && env.State == "deploying" {
			if env.CurrentDeploymentID != "" && env.CurrentDeploymentID != dep.ID {
				env.State = envStateReady
			} else {
				env.State = envStateFailed
			}
			env.LastErrorCode = "interrupted"
			env.LastErrorMessage = "deployment interrupted by an aiployd restart"
			_ = m.st.UpdateEnvironment(env)
		}
	}

	queued, err := m.st.ListDeploymentsByState(stateQueued)
	if err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(queued))
	for _, dep := range queued {
		ids = append(ids, dep.ID)
	}
	return ids, nil
}
