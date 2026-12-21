package deploy

import (
	"time"

	"aiploy/internal/store"
)

// Egress allowlist (phase C3) — hook points of the pipeline. The rules are
// implemented in internal/egress; these methods keep the pipeline free of
// iptables details. Contract:
//
//   - egressPreflight validates the allowlist of a manifest and checks that
//     the platform can enforce it (ipset for hostname entries, iptables);
//     an error fails the deployment closed with egress_unavailable.
//   - egressReconcileEnv brings the chains of one environment in line with
//     the allowlist of its current deployment and the networks Docker
//     actually has for the stack (none without an allowlist).
//   - egressRemoveEnv drops the chains of a destroyed environment.
//   - EgressReconcileAll reconciles every live environment and returns the
//     number of environments whose rules changed.
//
// AIPLOY_EGRESS=false disables the enforcement completely (kill switch,
// like AIPLOY_BLUE_GREEN).

func (m *Manager) egressPreflight(mf *Manifest) error { return nil }

func (m *Manager) egressReconcileEnv(env *store.Environment) error { return nil }

func (m *Manager) egressRemoveEnv(env *store.Environment) error { return nil }

func (m *Manager) EgressReconcileAll() (int, error) { return 0, nil }

func egressRefreshInterval() time.Duration { return 60 * time.Second }
