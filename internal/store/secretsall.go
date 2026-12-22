package store

// AllSecretValues returns the distinct plaintext secret values of every
// environment, including destroyed ones (phase D, log masking of spec 07
// §4.4): the platform journals and the logs of a deployment of a destroyed
// environment are masked against every secret that exists on this host, not
// only against the secrets of live environments. One query joins secrets to
// environments; the values are decrypted with the master key. The values
// exist only for masking — they are never logged.
func (s *Store) AllSecretValues() ([]string, error) {
	rows, err := s.db.Query(`SELECT DISTINCT s.value_enc FROM secrets s JOIN environments e ON e.id = s.environment_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	seen := map[string]bool{}
	var out []string
	for rows.Next() {
		var enc []byte
		if err := rows.Scan(&enc); err != nil {
			continue
		}
		// A value that cannot be decrypted cannot appear in a log either;
		// skip it instead of failing the whole masking read.
		v, err := s.decrypt(enc)
		if err != nil {
			continue
		}
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out, rows.Err()
}
