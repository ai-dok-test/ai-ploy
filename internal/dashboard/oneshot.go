package dashboard

// One-time secrets (spec 07 §1: a secret is shown at most once) live on the
// SERVER, keyed by the session: the action stores the value, the page of
// the redirect target shows it exactly once in a marked block, the first
// read deletes it.
//
// The value never travels through a cookie: the flash cookie is readable by
// every tab of the browser, stays in it and would show the secret again on
// whatever page comes next (and not at all when the operator follows a
// download or a poll). The server-side store is bounded and dies with the
// session.

import "sync"

// oneShotMax bounds the store: at most this many sessions have a pending
// one-time value (the oldest entry is evicted first).
const oneShotMax = 256

// oneShotNote is the sentence above the value: it is shown only once.
const oneShotNote = "Dieser Wert wird nur einmal angezeigt — bitte jetzt kopieren und sicher verwahren."

// oneShot is one pending one-time secret.
type oneShot struct {
	Path     string // the page that shows it (the redirect target)
	Label    string // "Neuer API-Token"
	Value    string // the secret itself
	Username string // the operator (for the log-out-everywhere cleanup)
}

// OneShotData is what the layout renders.
type OneShotData struct {
	Label string
	Note  string
	Value string
}

// oneShotStore keeps the pending one-time values (in memory, like the
// rate limits of the API: it resets with the daemon).
type oneShotStore struct {
	mu    sync.Mutex
	items map[string]oneShot
	order []string
}

func newOneShotStore() *oneShotStore { return &oneShotStore{items: map[string]oneShot{}} }

// put stores a value for the session (the oldest entry is evicted above
// the bound).
func (o *oneShotStore) put(sessionID string, item oneShot) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if _, ok := o.items[sessionID]; !ok {
		o.order = append(o.order, sessionID)
		for len(o.order) > oneShotMax {
			delete(o.items, o.order[0])
			o.order = o.order[1:]
		}
	}
	o.items[sessionID] = item
}

// take returns the value of the session when the page is the one that shows
// it (the redirect target) and deletes it — the value is shown exactly
// once. A page that is not the target keeps the entry: it is shown later,
// at the target, exactly once.
func (o *oneShotStore) take(sessionID, path string) (oneShot, bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	item, ok := o.items[sessionID]
	if !ok {
		return oneShot{}, false
	}
	if item.Path != "" && item.Path != path {
		return oneShot{}, false
	}
	delete(o.items, sessionID)
	o.dropOrder(sessionID)
	return item, true
}

// drop removes the entry of one session (the session ended).
func (o *oneShotStore) drop(sessionID string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	delete(o.items, sessionID)
	o.dropOrder(sessionID)
}

// dropUser removes the entries of every session of one operator (log out
// everywhere).
func (o *oneShotStore) dropUser(username string) {
	if username == "" {
		return
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	for id, item := range o.items {
		if item.Username == username {
			delete(o.items, id)
			o.dropOrder(id)
		}
	}
}

// dropOrder forgets a session id in the insertion order (the caller holds
// the lock).
func (o *oneShotStore) dropOrder(sessionID string) {
	for i, id := range o.order {
		if id == sessionID {
			o.order = append(o.order[:i], o.order[i+1:]...)
			return
		}
	}
}

// putOneShot stores a one-time value for the session of the request.
func (s *Server) putOneShot(sessionID, username, path, label, value string) {
	if sessionID == "" || value == "" {
		return
	}
	s.oneShots.put(sessionID, oneShot{Path: path, Label: label, Value: value, Username: username})
}

// takeOneShot returns the one-time value of the session when the current
// page is the one that shows it (and deletes it).
func (s *Server) takeOneShot(sessionID, path string) *OneShotData {
	if sessionID == "" {
		return nil
	}
	item, ok := s.oneShots.take(sessionID, path)
	if !ok {
		return nil
	}
	return &OneShotData{Label: item.Label, Note: oneShotNote, Value: item.Value}
}

// dropOneShots forgets the pending one-time values of a session (it ended).
func (s *Server) dropOneShots(sessionID, username string) {
	if s.forms != nil {
		s.forms.drop(sessionID)
	}
	s.oneShots.drop(sessionID)
	if username != "" {
		s.oneShots.dropUser(username)
	}
}

// OneShot queues a one-time secret for the redirect target: the value is
// kept on the server (keyed by the session) and shown exactly once, in the
// page of the given path — never in a cookie, never in a flash.
func (cx *Context) OneShot(path, label, value string) {
	cx.srv.putOneShot(cx.Session.ID, cx.Session.Username, path, label, value)
}
