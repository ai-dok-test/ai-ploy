package store

import (
	"strconv"
	"strings"
)

// Credential names of the GitHub App records (phase C6). The table
// credentials carries them encrypted: the App credentials under the platform
// scope, the installation id under the project scope.
const (
	GitHubAppIDName        = "app_id"
	GitHubAppKeyName       = "private_key"
	GitHubInstallationName = "installation"
)

// SetGitHubApp stores the platform-level App credentials (app id and
// private key PEM, encrypted via the credentials table).
func (s *Store) SetGitHubApp(appID, privateKeyPEM string) error {
	if err := s.SetCredential(CredentialScopePlatform, CredentialKindGitHubApp, GitHubAppKeyName, privateKeyPEM); err != nil {
		return err
	}
	return s.SetCredential(CredentialScopePlatform, CredentialKindGitHubApp, GitHubAppIDName, appID)
}

// GitHubApp returns the stored App credentials; ok is false unless both the
// app id and the private key exist (a half-written state is not configured).
func (s *Store) GitHubApp() (appID, privateKeyPEM string, ok bool, err error) {
	appID, ok, err = s.Credential(CredentialScopePlatform, CredentialKindGitHubApp, GitHubAppIDName)
	if err != nil || !ok {
		return "", "", false, err
	}
	privateKeyPEM, ok, err = s.Credential(CredentialScopePlatform, CredentialKindGitHubApp, GitHubAppKeyName)
	if err != nil || !ok {
		return "", "", false, err
	}
	return appID, privateKeyPEM, true, nil
}

// GitHubAppConfigured reports whether a complete App credential set exists,
// without decrypting the values.
func (s *Store) GitHubAppConfigured() (bool, error) {
	names, err := s.CredentialNames(CredentialScopePlatform, CredentialKindGitHubApp)
	if err != nil {
		return false, err
	}
	hasID, hasKey := false, false
	for _, n := range names {
		switch n {
		case GitHubAppIDName:
			hasID = true
		case GitHubAppKeyName:
			hasKey = true
		}
	}
	return hasID && hasKey, nil
}

// DeleteGitHubApp removes the platform-level App credentials. The
// installations of the projects stay (they are removed per project).
func (s *Store) DeleteGitHubApp() error {
	if err := s.DeleteCredential(CredentialScopePlatform, CredentialKindGitHubApp, GitHubAppKeyName); err != nil {
		return err
	}
	return s.DeleteCredential(CredentialScopePlatform, CredentialKindGitHubApp, GitHubAppIDName)
}

// SetGitHubInstallation stores the installation id of a project.
func (s *Store) SetGitHubInstallation(project string, id int64) error {
	return s.SetCredential(project, CredentialKindGitHubInstallation, GitHubInstallationName, strconv.FormatInt(id, 10))
}

// GitHubInstallation returns the stored installation id of a project; ok is
// false when none is stored (or the stored value is not a positive id).
func (s *Store) GitHubInstallation(project string) (int64, bool, error) {
	v, ok, err := s.Credential(project, CredentialKindGitHubInstallation, GitHubInstallationName)
	if err != nil || !ok {
		return 0, false, err
	}
	id, perr := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
	if perr != nil || id <= 0 {
		return 0, false, nil
	}
	return id, true, nil
}

// DeleteGitHubInstallation removes the installation id of a project; it is
// no error when none is stored.
func (s *Store) DeleteGitHubInstallation(project string) error {
	return s.DeleteCredential(project, CredentialKindGitHubInstallation, GitHubInstallationName)
}
