package store

// The secret of the project-scoped token of the agent (spec 08 §4.3).
//
// The token itself is a row in `tokens` like every other token (role
// `agent`, scope the project). The platform must be able to write the token
// into the configuration of the agent container again — the container can be
// rebuilt and the directory of the project is written from scratch. The
// plaintext of an ordinary token is not recoverable (only its SHA-256 is
// stored), therefore the secret of the agent token is stored **encrypted**
// in `credentials` — the same way the other secrets of the platform are.
//
// The secret never appears in an answer of the API, never in a log line and
// never outside the container it belongs to.

// CredentialKindAgentToken is the kind of the credential that carries the
// secret of a project-scoped agent token (scope: the project, name: the id
// of the token).
const CredentialKindAgentToken = "agent_token"

// SetAgentTokenSecret stores the secret of a project-scoped agent token
// encrypted.
func (s *Store) SetAgentTokenSecret(project, tokenID, secret string) error {
	return s.SetCredential(project, CredentialKindAgentToken, tokenID, secret)
}

// AgentTokenSecret reads the secret of a project-scoped agent token. It
// reports false when the token has no stored secret (an agent token of an
// earlier version, created by hand).
func (s *Store) AgentTokenSecret(project, tokenID string) (string, bool, error) {
	return s.Credential(project, CredentialKindAgentToken, tokenID)
}

// AgentTokens lists the agent tokens that are scoped to a project and are
// not revoked. The platform uses it to reuse an existing token instead of
// minting a new one (spec 08 §4.3: the endpoint is idempotent).
func (s *Store) AgentTokens(project string) ([]Token, error) {
	all, err := s.ListTokens()
	if err != nil {
		return nil, err
	}
	var out []Token
	for _, t := range all {
		if t.Role != "agent" || t.ScopeProject != project || t.RevokedAt != "" {
			continue
		}
		out = append(out, t)
	}
	return out, nil
}
