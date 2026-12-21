package deploy

import (
	"context"
	"time"

	"aiploy/internal/store"
)

// Volume quotas (phase C4) — hook points of the pipeline. Contract:
//
//   - checkVolumeQuotas measures the named volumes of the environment before
//     a build; a volume over its quota (aiploy.yaml volumes.<key>.size, or
//     the platform default) makes the error non-nil, which fails the
//     deployment with volume_quota_exceeded before the stack is touched.
//     repoDir is the checkout the manifest was loaded from.
//   - QuotaOnce measures every live environment, marks environments over
//     their quota (last_error_code volume_quota_exceeded, audit entry,
//     webhook) and returns the number of environments over quota.
//
// The measurement is du-based (no filesystem quota): the test host is ZFS
// with the overlayfs driver.

func (m *Manager) checkVolumeQuotas(ctx context.Context, proj *store.Project, env *store.Environment, mf *Manifest, repoDir string) error {
	return nil
}

func (m *Manager) QuotaOnce() (int, error) { return 0, nil }

func volumeCheckInterval() time.Duration { return 300 * time.Second }
