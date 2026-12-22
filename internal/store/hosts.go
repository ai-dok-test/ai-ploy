package store

// Attached hosts (phase D, spec 07 §4.7, table hosts of migration v9):
// every further host is an independent installation that the dashboard
// reaches over its own root with a dedicated operator token. The dedicated
// token and the client key are encrypted with the master key (AES-GCM, like
// every other secret) — only their ciphertext is stored, the Host struct
// carries the decrypted values and never serializes them.

import "database/sql"

// Host is an attached host with its credentials decrypted on read. Token
// and ClientKey are never logged and never appear in JSON.
type Host struct {
	ID            string
	Name          string
	Domain        string
	CAPEM         string // the pinned platform root (public material)
	Token         string `json:"-"` // dedicated operator token on that host
	RemoteTokenID string
	ClientCert    string // PEM, "" when the host needs no client certificate
	ClientKey     string `json:"-"` // PEM, encrypted in the database
	MTLS          bool
	CreatedAt     string
	LastCheckAt   string
	LastError     string
}

const hostCols = `id,name,domain,ca_pem,token_enc,remote_token_id,client_cert,client_key_enc,mtls,created_at,last_check_at,last_error`

// scanHost reads one row and decrypts the secret columns. A row whose
// ciphertext does not decrypt (wrong master key) is reported as absent —
// a half-decrypted host must never be used.
func (s *Store) scanHost(row interface{ Scan(...any) error }) (Host, bool) {
	var h Host
	var tokenEnc, keyEnc []byte
	var mtls int
	if err := row.Scan(&h.ID, &h.Name, &h.Domain, &h.CAPEM, &tokenEnc, &h.RemoteTokenID,
		&h.ClientCert, &keyEnc, &mtls, &h.CreatedAt, &h.LastCheckAt, &h.LastError); err != nil {
		return Host{}, false
	}
	h.MTLS = mtls == 1
	if len(tokenEnc) > 0 {
		token, err := s.decrypt(tokenEnc)
		if err != nil {
			return Host{}, false
		}
		h.Token = token
	}
	if len(keyEnc) > 0 {
		key, err := s.decrypt(keyEnc)
		if err != nil {
			return Host{}, false
		}
		h.ClientKey = key
	}
	return h, true
}

// CreateHost stores a new attached host. ID and CreatedAt are set when
// empty; the returned Host carries the stored values.
func (s *Store) CreateHost(h Host) (Host, error) {
	if h.ID == "" {
		h.ID = RandID("host_")
	}
	if h.CreatedAt == "" {
		h.CreatedAt = now()
	}
	tokenEnc, err := s.encrypt(h.Token)
	if err != nil {
		return Host{}, err
	}
	var keyEnc []byte
	if h.ClientKey != "" {
		if keyEnc, err = s.encrypt(h.ClientKey); err != nil {
			return Host{}, err
		}
	}
	mtls := 0
	if h.MTLS {
		mtls = 1
	}
	_, err = s.db.Exec(`INSERT INTO hosts(`+hostCols+`) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`,
		h.ID, h.Name, h.Domain, h.CAPEM, tokenEnc, h.RemoteTokenID, h.ClientCert, keyEnc, mtls, h.CreatedAt, h.LastCheckAt, h.LastError)
	if err != nil {
		return Host{}, err
	}
	return h, nil
}

func (s *Store) HostByID(id string) (Host, bool) {
	return s.scanHost(s.db.QueryRow(`SELECT `+hostCols+` FROM hosts WHERE id=?`, id))
}

func (s *Store) HostByName(name string) (Host, bool) {
	return s.scanHost(s.db.QueryRow(`SELECT `+hostCols+` FROM hosts WHERE name=?`, name))
}

func (s *Store) HostByDomain(domain string) (Host, bool) {
	return s.scanHost(s.db.QueryRow(`SELECT `+hostCols+` FROM hosts WHERE domain=?`, domain))
}

// ListHosts returns every attached host ordered by creation.
func (s *Store) ListHosts() ([]Host, error) {
	rows, err := s.db.Query(`SELECT ` + hostCols + ` FROM hosts ORDER BY created_at, name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Host
	for rows.Next() {
		if h, ok := s.scanHost(rows); ok {
			out = append(out, h)
		}
	}
	return out, rows.Err()
}

// UpdateHostCheck writes the cached reachability of the check loop. A
// failure only marks the host, never removes it.
func (s *Store) UpdateHostCheck(id, lastCheckAt, lastError string) error {
	_, err := s.db.Exec(`UPDATE hosts SET last_check_at=?, last_error=? WHERE id=?`, lastCheckAt, lastError, id)
	return err
}

// UpdateHostCert stores the (renewed) client certificate and its encrypted
// key and switches the mTLS flag: the attach (second enrollment) and the
// later enrollment of a host that switched to mtls_mode: required both go
// through here.
func (s *Store) UpdateHostCert(id, certPEM, keyPEM string, mtls bool) error {
	var keyEnc []byte
	if keyPEM != "" {
		enc, err := s.encrypt(keyPEM)
		if err != nil {
			return err
		}
		keyEnc = enc
	}
	m := 0
	if mtls {
		m = 1
	}
	res, err := s.db.Exec(`UPDATE hosts SET client_cert=?, client_key_enc=?, mtls=? WHERE id=?`, certPEM, keyEnc, m, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// DeleteHost forgets an attached host and every stored credential of it.
func (s *Store) DeleteHost(id string) error {
	_, err := s.db.Exec(`DELETE FROM hosts WHERE id=?`, id)
	return err
}

// CountHosts returns the number of attached hosts (limit 32, spec 07 §10).
func (s *Store) CountHosts() int {
	var n int
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM hosts`).Scan(&n)
	return n
}
