package agentui

import (
	"sync"
	"time"

	"aiploy/internal/dashboard"
)

// The pending login (the state between the password step and the TOTP
// step) and the candidate seeds of the enrollment. Both live in memory
// only — the pending state is bound to the source address that verified
// the password, the candidate seed dies with the pending login.
//
// The state of the gate is its own: the dashboard keeps its own pending
// logins under its own cookie. A copy of a cookie value can therefore
// never complete a sign-in of the other side.
type pendingLogin struct {
	username     string
	ip           string
	enrolled     bool
	passwordHash string
	candidateKey string
	expires      time.Time
}

// pendingStore holds the pending logins of the gate.
type pendingStore struct {
	mu      sync.Mutex
	entries map[string]pendingLogin
}

func newPendingStore() *pendingStore {
	return &pendingStore{entries: map[string]pendingLogin{}}
}

// putWithID stores a pending login under a known id. Abandoned entries
// are swept opportunistically; the candidate seeds of the swept entries
// are returned, so that the caller can drop them (a seed of an expired
// login must not stay in memory forever).
func (p *pendingStore) putWithID(id string, e pendingLogin) []string {
	p.mu.Lock()
	now := time.Now()
	var stale []string
	for k, v := range p.entries {
		if now.After(v.expires) {
			delete(p.entries, k)
			if v.candidateKey != "" {
				stale = append(stale, v.candidateKey)
			}
		}
	}
	p.entries[id] = e
	p.mu.Unlock()
	return stale
}

// get returns the pending login of an id (false when it is unknown or
// expired). The candidate seed of an expired entry is returned as well,
// so that the caller can drop it.
func (p *pendingStore) get(id string) (pendingLogin, bool, string) {
	if id == "" {
		return pendingLogin{}, false, ""
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	e, ok := p.entries[id]
	if !ok {
		return pendingLogin{}, false, ""
	}
	if time.Now().After(e.expires) {
		delete(p.entries, id)
		return pendingLogin{}, false, e.candidateKey
	}
	return e, true, ""
}

// drop removes a pending login.
func (p *pendingStore) drop(id string) {
	p.mu.Lock()
	delete(p.entries, id)
	p.mu.Unlock()
}

// candidateStore holds the candidate seeds of the enrollment (the seed is
// kept until the operator proves possession with a valid code).
type candidateStore struct {
	mu      sync.Mutex
	entries map[string]string
}

func newCandidateStore() *candidateStore {
	return &candidateStore{entries: map[string]string{}}
}

// put stores a candidate seed under a key.
func (c *candidateStore) put(key, seed string) {
	c.mu.Lock()
	c.entries[key] = seed
	c.mu.Unlock()
}

// peek returns the candidate seed of a key without removing it.
func (c *candidateStore) peek(key string) (string, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	v, ok := c.entries[key]
	return v, ok
}

// drop removes the candidate seed of a key.
func (c *candidateStore) drop(key string) {
	c.mu.Lock()
	delete(c.entries, key)
	c.mu.Unlock()
}

// newCandidateSeed returns a fresh TOTP seed for the enrollment (the
// dashboard's own generator, so both sides use the same parameters).
func newCandidateSeed() (string, error) {
	return dashboard.NewTOTPSecret()
}
