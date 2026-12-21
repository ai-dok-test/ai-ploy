package store

import "database/sql"

// Volume quotas (phase C4): the persistence of the measurements behind
// internal/deploy/quota.go. One row per (environment, compose volume key):
// the docker volume that was measured, the quota it is compared against,
// the usage and the alarm state (exceeded_at).
//
// The rows are bookkeeping, not configuration: a missing row only means
// "never measured". The quota itself comes from the aiploy.yaml of the
// current deployment or from the platform default (volume_default_quota).

// VolumeQuota is one row of volume_quotas.
type VolumeQuota struct {
	EnvironmentID string
	VolumeKey     string
	DockerName    string
	QuotaBytes    int64
	LastBytes     int64
	LastCheckedAt string
	ExceededAt    string
}

// OverQuota reports whether the row is in the alarm state.
func (q VolumeQuota) OverQuota() bool { return q.ExceededAt != "" }

const volumeQuotaCols = `environment_id, volume_key, docker_name, quota_bytes, last_bytes, last_checked_at, exceeded_at`

// UpsertVolumeQuota writes a measurement. exceeded decides the alarm state:
// true sets exceeded_at (keeping the first timestamp of the ongoing
// exceedance), false clears it. The caller learns whether an exceedance is
// new from ListOverQuotaVolumes before the upsert.
func (s *Store) UpsertVolumeQuota(q VolumeQuota, exceeded bool) error {
	exceededAt := ""
	if exceeded {
		exceededAt = now()
	}
	_, err := s.db.Exec(`INSERT INTO volume_quotas(environment_id, volume_key, docker_name, quota_bytes, last_bytes, last_checked_at, exceeded_at)
		VALUES(?,?,?,?,?,?,?)
		ON CONFLICT(environment_id, volume_key) DO UPDATE SET
			docker_name=excluded.docker_name,
			quota_bytes=excluded.quota_bytes,
			last_bytes=excluded.last_bytes,
			last_checked_at=excluded.last_checked_at,
			exceeded_at=CASE
				WHEN excluded.exceeded_at='' THEN ''
				ELSE COALESCE(NULLIF(volume_quotas.exceeded_at,''), excluded.exceeded_at)
			END`,
		q.EnvironmentID, q.VolumeKey, q.DockerName, q.QuotaBytes, q.LastBytes, q.LastCheckedAt, exceededAt)
	return err
}

// ListVolumeQuotas returns all measurement rows of an environment.
func (s *Store) ListVolumeQuotas(environmentID string) ([]VolumeQuota, error) {
	rows, err := s.db.Query(`SELECT `+volumeQuotaCols+` FROM volume_quotas WHERE environment_id=? ORDER BY volume_key`, environmentID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanVolumeQuotas(rows)
}

// ListOverQuotaVolumes returns the rows of an environment that are over
// their quota right now (the alarm state of the loop).
func (s *Store) ListOverQuotaVolumes(environmentID string) ([]VolumeQuota, error) {
	rows, err := s.db.Query(`SELECT `+volumeQuotaCols+` FROM volume_quotas WHERE environment_id=? AND exceeded_at<>'' ORDER BY volume_key`, environmentID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanVolumeQuotas(rows)
}

func scanVolumeQuotas(rows *sql.Rows) ([]VolumeQuota, error) {
	var out []VolumeQuota
	for rows.Next() {
		var q VolumeQuota
		if err := rows.Scan(&q.EnvironmentID, &q.VolumeKey, &q.DockerName, &q.QuotaBytes, &q.LastBytes, &q.LastCheckedAt, &q.ExceededAt); err != nil {
			return nil, err
		}
		out = append(out, q)
	}
	return out, rows.Err()
}

// ClearVolumeQuotaExceeded ends the alarm state of one volume (the usage is
// back below the quota, or the volume is gone).
func (s *Store) ClearVolumeQuotaExceeded(environmentID, volumeKey string) error {
	_, err := s.db.Exec(`UPDATE volume_quotas SET exceeded_at='' WHERE environment_id=? AND volume_key=?`, environmentID, volumeKey)
	return err
}

// PruneVolumeQuotas removes the rows of environments that do not exist
// anymore or are destroyed. It returns the number of removed rows.
func (s *Store) PruneVolumeQuotas() (int64, error) {
	res, err := s.db.Exec(`DELETE FROM volume_quotas WHERE environment_id NOT IN (SELECT id FROM environments WHERE destroyed_at='')`)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// ClearEnvironmentLastErrorIfCode clears the last error columns of an
// environment, but only while the code still is the given one: the quota
// loop clears its own volume_quota_exceeded and must not wipe the error of
// the runtime monitor or of a deployment. It returns the number of affected
// rows: 0 means that another code (or no code) was set.
func (s *Store) ClearEnvironmentLastErrorIfCode(environmentID, code string) (int64, error) {
	res, err := s.db.Exec(`UPDATE environments SET last_error_code='', last_error_message='' WHERE id=? AND last_error_code=?`, environmentID, code)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
