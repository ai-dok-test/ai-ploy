package store

import (
	"path/filepath"
	"testing"
)

// openQuotaStore opens a fresh store for the quota method tests and creates
// one environment.
func openQuotaStore(t *testing.T) (*Store, Environment) {
	t.Helper()
	dir := t.TempDir()
	st, err := openWith(filepath.Join(dir, "aiploy.db"), filepath.Join(dir, "master.key"), migrations)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { st.Close() })
	env, err := st.CreateEnvironment("shop", "dev", "", "lan")
	if err != nil {
		t.Fatalf("create environment: %v", err)
	}
	return st, env
}

// The measurement rows round-trip: upsert, alarm state, recovery, and the
// first exceeded_at survives a repeated exceedance (no timestamp churn).
func TestVolumeQuotaStoreRoundTrip(t *testing.T) {
	st, env := openQuotaStore(t)

	row := VolumeQuota{
		EnvironmentID: env.ID, VolumeKey: "db", DockerName: "aiploy-shop-dev_db",
		QuotaBytes: 1 << 30, LastBytes: 100, LastCheckedAt: "2026-06-01T00:00:00Z",
	}
	if err := st.UpsertVolumeQuota(row, false); err != nil {
		t.Fatalf("upsert below quota: %v", err)
	}
	rows, err := st.ListVolumeQuotas(env.ID)
	if err != nil || len(rows) != 1 {
		t.Fatalf("rows: %+v err=%v", rows, err)
	}
	if rows[0].OverQuota() {
		t.Error("a fresh measurement must not be over quota")
	}
	if over, err := st.ListOverQuotaVolumes(env.ID); err != nil || len(over) != 0 {
		t.Fatalf("over-quota rows below quota: %+v err=%v", over, err)
	}

	// The volume exceeds its quota: the alarm state is set.
	row.LastBytes = 2000
	row.LastCheckedAt = "2026-06-01T00:05:00Z"
	if err := st.UpsertVolumeQuota(row, true); err != nil {
		t.Fatalf("upsert over quota: %v", err)
	}
	over, err := st.ListOverQuotaVolumes(env.ID)
	if err != nil || len(over) != 1 {
		t.Fatalf("over-quota rows: %+v err=%v", over, err)
	}
	if over[0].ExceededAt == "" {
		t.Error("exceeded_at is not set")
	}
	// A second exceedance keeps the first timestamp.
	first := over[0].ExceededAt
	row.LastBytes = 3000
	if err := st.UpsertVolumeQuota(row, true); err != nil {
		t.Fatalf("second upsert: %v", err)
	}
	over, _ = st.ListOverQuotaVolumes(env.ID)
	if len(over) != 1 || over[0].ExceededAt != first {
		t.Fatalf("exceeded_at churned: %q -> %q", first, over[0].ExceededAt)
	}
	if over[0].LastBytes != 3000 {
		t.Errorf("last_bytes = %d, want 3000", over[0].LastBytes)
	}

	// Recovery clears the alarm state but keeps the measurement.
	row.LastBytes = 100
	if err := st.UpsertVolumeQuota(row, false); err != nil {
		t.Fatalf("recovery upsert: %v", err)
	}
	if over, err := st.ListOverQuotaVolumes(env.ID); err != nil || len(over) != 0 {
		t.Fatalf("rows after recovery: %+v err=%v", over, err)
	}
	rows, _ = st.ListVolumeQuotas(env.ID)
	if len(rows) != 1 || rows[0].LastBytes != 100 || rows[0].ExceededAt != "" {
		t.Fatalf("row after recovery: %+v", rows[0])
	}
}

// PruneVolumeQuotas removes the rows of destroyed environments and keeps
// the rows of the live ones.
func TestVolumeQuotaStorePrune(t *testing.T) {
	st, env := openQuotaStore(t)

	// A second environment that is destroyed afterwards.
	gone, err := st.CreateEnvironment("shop", "preview", "", "lan")
	if err != nil {
		t.Fatalf("create second environment: %v", err)
	}
	gone.State = "destroyed"
	gone.DestroyedAt = "2026-06-01T00:00:00Z"
	if err := st.UpdateEnvironment(gone); err != nil {
		t.Fatalf("destroy second environment: %v", err)
	}

	for _, e := range []Environment{env, gone} {
		if err := st.UpsertVolumeQuota(VolumeQuota{
			EnvironmentID: e.ID, VolumeKey: "db", DockerName: e.ID + "_db",
			QuotaBytes: 100, LastBytes: 10, LastCheckedAt: "2026-06-01T00:00:00Z",
		}, false); err != nil {
			t.Fatalf("upsert: %v", err)
		}
	}
	n, err := st.PruneVolumeQuotas()
	if err != nil {
		t.Fatalf("prune: %v", err)
	}
	if n != 1 {
		t.Fatalf("prune removed %d row(s), want 1", n)
	}
	if rows, _ := st.ListVolumeQuotas(env.ID); len(rows) != 1 {
		t.Fatalf("the rows of the live environment were pruned: %+v", rows)
	}
	if rows, _ := st.ListVolumeQuotas(gone.ID); len(rows) != 0 {
		t.Fatalf("the rows of the destroyed environment survived: %+v", rows)
	}
	// A second prune changes nothing.
	if n, err = st.PruneVolumeQuotas(); err != nil || n != 0 {
		t.Fatalf("second prune: %d row(s) err=%v", n, err)
	}
}

// ClearEnvironmentLastErrorIfCode clears only its own error code: the
// errors of the monitor and of the deployment pipeline stay.
func TestVolumeQuotaStoreClearErrorIfCode(t *testing.T) {
	st, env := openQuotaStore(t)

	if _, err := st.SetEnvironmentLastError(env.ID, "runtime_unhealthy", "probe failed"); err != nil {
		t.Fatalf("set error: %v", err)
	}
	// A foreign code is not cleared.
	n, err := st.ClearEnvironmentLastErrorIfCode(env.ID, "volume_quota_exceeded")
	if err != nil || n != 0 {
		t.Fatalf("clear with foreign code: n=%d err=%v", n, err)
	}
	e, ok := st.EnvironmentByKind("shop", "dev")
	if !ok || e.LastErrorCode != "runtime_unhealthy" {
		t.Fatalf("foreign error was wiped: %+v ok=%v", e, ok)
	}
	// The own code is cleared.
	if _, err := st.SetEnvironmentLastError(env.ID, "volume_quota_exceeded", "db over quota"); err != nil {
		t.Fatalf("set error: %v", err)
	}
	if n, err = st.ClearEnvironmentLastErrorIfCode(env.ID, "volume_quota_exceeded"); err != nil || n != 1 {
		t.Fatalf("clear with own code: n=%d err=%v", n, err)
	}
	if e, _ = st.EnvironmentByKind("shop", "dev"); e.LastErrorCode != "" || e.LastErrorMessage != "" {
		t.Fatalf("own error was not cleared: %+v", e)
	}
	// Clearing again changes nothing.
	if n, err = st.ClearEnvironmentLastErrorIfCode(env.ID, "volume_quota_exceeded"); err != nil || n != 0 {
		t.Fatalf("second clear: n=%d err=%v", n, err)
	}
}
