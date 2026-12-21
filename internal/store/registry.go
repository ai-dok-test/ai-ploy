package store

import (
	"encoding/json"
)

// Registry credentials and build secrets of a project (phase C7), stored on
// top of the credentials helper (credentials.go, kind registry resp.
// build_secret, scope = project name). Values are encrypted at rest and are
// never returned by the API: GET lists hosts with usernames and secret names
// only. The password and the secret values are read by the deployment
// pipeline alone, in memory, for the duration of one deployment.

// RegistryAuth is one stored registry credential of a project.
type RegistryAuth struct {
	Host     string
	Username string
	Password string
}

// registryAuthJSON is the JSON shape of the stored value of kind registry
// (name = host): {"username": "...", "password": "..."}.
type registryAuthJSON struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

// SetRegistryCredential stores (upserts) the credentials of one registry
// host for a project.
func (s *Store) SetRegistryCredential(project, host, username, password string) error {
	value, err := json.Marshal(registryAuthJSON{Username: username, Password: password})
	if err != nil {
		return err
	}
	return s.SetCredential(project, CredentialKindRegistry, host, string(value))
}

// RegistryCredential returns the credentials of one host.
func (s *Store) RegistryCredential(project, host string) (username, password string, ok bool, err error) {
	value, ok, err := s.Credential(project, CredentialKindRegistry, host)
	if err != nil || !ok {
		return "", "", false, err
	}
	var auth registryAuthJSON
	if err := json.Unmarshal([]byte(value), &auth); err != nil {
		return "", "", false, err
	}
	return auth.Username, auth.Password, true, nil
}

// RegistryCredentials lists every stored registry credential of a project,
// ordered by host.
func (s *Store) RegistryCredentials(project string) ([]RegistryAuth, error) {
	hosts, err := s.CredentialNames(project, CredentialKindRegistry)
	if err != nil {
		return nil, err
	}
	out := make([]RegistryAuth, 0, len(hosts))
	for _, host := range hosts {
		username, password, ok, err := s.RegistryCredential(project, host)
		if err != nil {
			return nil, err
		}
		if !ok {
			continue
		}
		out = append(out, RegistryAuth{Host: host, Username: username, Password: password})
	}
	return out, nil
}

// DeleteRegistryCredential removes the credentials of one host. Deleting an
// absent host is not an error.
func (s *Store) DeleteRegistryCredential(project, host string) error {
	return s.DeleteCredential(project, CredentialKindRegistry, host)
}

// SetBuildSecret stores (upserts) one build secret of a project.
func (s *Store) SetBuildSecret(project, name, value string) error {
	return s.SetCredential(project, CredentialKindBuildSecret, name, value)
}

// BuildSecret returns one build secret.
func (s *Store) BuildSecret(project, name string) (string, bool, error) {
	return s.Credential(project, CredentialKindBuildSecret, name)
}

// BuildSecretNames lists the names of the build secrets of a project.
func (s *Store) BuildSecretNames(project string) ([]string, error) {
	return s.CredentialNames(project, CredentialKindBuildSecret)
}

// BuildSecrets returns every build secret of a project (name -> value,
// ordered by name). The map feeds the transient secret files of a deployment
// and nothing else — it must never reach a response, a log or a file the
// pipeline does not own.
func (s *Store) BuildSecrets(project string) (map[string]string, error) {
	names, err := s.BuildSecretNames(project)
	if err != nil {
		return nil, err
	}
	out := make(map[string]string, len(names))
	for _, name := range names {
		value, ok, err := s.Credential(project, CredentialKindBuildSecret, name)
		if err != nil {
			return nil, err
		}
		if !ok {
			continue
		}
		out[name] = value
	}
	return out, nil
}

// DeleteBuildSecret removes one build secret. Deleting an absent name is not
// an error.
func (s *Store) DeleteBuildSecret(project, name string) error {
	return s.DeleteCredential(project, CredentialKindBuildSecret, name)
}
