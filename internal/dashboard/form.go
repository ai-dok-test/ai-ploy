// Preserved form inputs after a failed action (stage 4 of the dashboard
// polish): when an action answers with an error, the redirect target shows
// the flash — and the values the operator just typed, so a correction does
// not start from an empty form. The values live on the SERVER, keyed by the
// session (like the one-time secrets in oneshot.go), are consumed by the
// first render of the target page and die with the session.
//
// Secrets are never preserved: passwords, tokens, codes, private keys, the
// pasted host line (it carries the operator token) and the secret values of
// the secret forms are filtered out on save.
package dashboard

import (
	"net/url"
	"strings"
	"sync"
)

// formMaxSessions bounds the store like oneShotMax; formMaxValueRunes caps
// every preserved value.
const (
	formMaxSessions   = 256
	formMaxValueRunes = 4096
)

// formEntry is the preserved input of one failed submission.
type formEntry struct {
	Path   string            // the page that shows the values again
	Values map[string]string // field name → first submitted value
}

// formStore keeps at most one entry per session (the latest failure wins).
type formStore struct {
	mu    sync.Mutex
	items map[string]formEntry
	order []string
}

func newFormStore() *formStore { return &formStore{items: map[string]formEntry{}} }

func (o *formStore) put(sessionID string, item formEntry) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if _, ok := o.items[sessionID]; !ok {
		o.order = append(o.order, sessionID)
		for len(o.order) > formMaxSessions {
			delete(o.items, o.order[0])
			o.order = o.order[1:]
		}
	}
	o.items[sessionID] = item
}

// take returns the preserved values when the page is the redirect target
// and deletes them — shown once, like the flash. A different page keeps
// the entry for its target.
func (o *formStore) take(sessionID, path string) (map[string]string, bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	item, ok := o.items[sessionID]
	if !ok || item.Path != path {
		return nil, false
	}
	delete(o.items, sessionID)
	for i, id := range o.order {
		if id == sessionID {
			o.order = append(o.order[:i], o.order[i+1:]...)
			break
		}
	}
	return item.Values, true
}

func (o *formStore) drop(sessionID string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	delete(o.items, sessionID)
	for i, id := range o.order {
		if id == sessionID {
			o.order = append(o.order[:i], o.order[i+1:]...)
			break
		}
	}
}

// formFieldSkip reports whether a submitted field must never be preserved
// (secrets and confirmations).
//
// The host line ("line") carries the operator token of the installer — it
// is a secret like the token field itself and never comes back.
func formFieldSkip(name string) bool {
	lower := strings.ToLower(name)
	switch name {
	case "_csrf", "code", "confirm", "private_key", "value", "line":
		return true
	}
	if strings.Contains(lower, "password") {
		return true
	}
	return strings.Contains(lower, "token") && !nonSecretTokenFields[lower]
}

// nonSecretTokenFields are the fields whose name carries "token" but no
// secret: the id of a token and the fields of the "Token erstellen" form
// (the secret of a token is never submitted — the API mints it).
var nonSecretTokenFields = map[string]bool{
	"token_id": true, "token_name": true, "token_role": true, "token_scope_project": true,
}

// saveForm keeps the non-secret inputs of a failed submission for the
// redirect target (query stripped: the target is matched by path).
func (s *Server) saveForm(sessionID, target string, form url.Values) {
	if sessionID == "" || s.forms == nil {
		return
	}
	if i := strings.Index(target, "?"); i >= 0 {
		target = target[:i]
	}
	values := map[string]string{}
	for name, vs := range form {
		if formFieldSkip(name) || len(vs) == 0 {
			continue
		}
		v := vs[0]
		if runes := []rune(v); len(runes) > formMaxValueRunes {
			v = string(runes[:formMaxValueRunes])
		}
		values[name] = v
	}
	if len(values) > 0 {
		s.forms.put(sessionID, formEntry{Path: target, Values: values})
	}
}

// takeForm returns the preserved inputs for this page render (nil: none).
func (s *Server) takeForm(sessionID, path string) map[string]string {
	if sessionID == "" || s.forms == nil {
		return nil
	}
	values, _ := s.forms.take(sessionID, path)
	return values
}
