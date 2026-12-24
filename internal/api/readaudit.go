package api

// The read audit (spec 02, "Basic rules": every call is recorded in the
// audit log).
//
// The write actions (project.create, env.destroy, …) are written by the
// handlers themselves — the action names stay exactly as they are. The read
// events are written here, in one place, for every read route of the API:
//
//   - the action carries the prefix "read." (read.project.list,
//     read.env.get, read.deploy.list, …), so that the read events can be
//     filtered from the write events (the filter of the audit log takes an
//     exact action or a resource prefix);
//   - the entry is written after the answer, with the status of the answer
//     — a read that ends in a 404 or a 403 is a read event too;
//   - the resource is the path of the call without the /v1/ prefix
//     ("projects/shop/environments/dev");
//   - GET /v1/audit is NOT audited: it would feed itself.
//
// The volume guard: the dashboard and the metrics poll every few seconds.
// Without a guard the audit table would consist of nothing but poll rows
// after a few hours and the interesting events would drown in them. Two
// measures keep the table usable:
//
//  1. At most readAuditPerMinute read events per token and minute are
//     written; the excess is dropped and counted in one log line per minute
//     and token. The write events are never dropped.
//  2. The read events have their own, shorter retention
//     (readAuditRetention). The daily cleanup of the platform keeps the 180
//     days of the write events; the read events are pruned by the API
//     itself — at most once a minute, so the prune never costs more than
//     one delete per minute.

import (
	"log"
	"net/http"
	"strings"
	"time"

	"aiploy/internal/store"
)

const (
	// readAuditPerMinute is the number of read events per token and minute
	// that reach the audit log. It is a third of the read calls that a
	// token may make per minute (120, spec 02): the polling clients stay
	// visible, a client that polls several endpoints at once does not fill
	// the table.
	readAuditPerMinute = 60

	// readAuditRetention is the retention of the read events. It is much
	// shorter than the 180 days of the write events (the daily cleanup):
	// a read event answers "who looked at what", and that question is
	// asked about the recent past.
	readAuditRetention = 7 * 24 * time.Hour
)

// statusWriter remembers the status of the answer: the read audit needs it
// (the entry carries the status of the call).
type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) {
	w.status = code
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	// A handler that writes the body without a status writes 200.
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(b)
}

// authRead wraps a read handler: the call is audited after the answer with
// the action of the route and the status of the answer.
//
// The token, the per-token rate limit and the mTLS binding are checked by
// auth() as usual: only a call that passed them reaches the audit.
func (s *Server) authRead(action string, next http.HandlerFunc) http.HandlerFunc {
	return s.auth(func(w http.ResponseWriter, r *http.Request) {
		tok, _ := tokenFrom(r)
		sw := &statusWriter{ResponseWriter: w}
		next(sw, r)
		s.auditRead(r, tok, action, sw.status)
	}, false)
}

// auditRead writes the read event of a call.
//
// The insert error is logged, never swallowed silently: a lost read event
// must be visible in the journal, even though the answer of the call has
// already been sent.
func (s *Server) auditRead(r *http.Request, tok store.Token, action string, status int) {
	if action == "" {
		return
	}
	if !s.readAuditAllowed(tok.ID) {
		return
	}
	resource := strings.TrimPrefix(r.URL.Path, "/v1/")
	if err := s.st.Audit(tok.ID, action, resource, status, clientIP(r)); err != nil {
		log.Printf("api: the read audit entry %q (%s) could not be written: %v", action, resource, err)
		return
	}
	s.pruneReadAudit()
}

// readAuditAllowed applies the volume guard: at most readAuditPerMinute
// read events per token and minute. The excess is dropped — and counted, so
// that the journal shows how many events the guard swallowed (once per
// minute and token, so the journal does not fill up either).
func (s *Server) readAuditAllowed(tokenID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	minute := time.Now().UTC().Format("2006-01-02T15:04")
	if s.readAuditMin != minute {
		s.readAudit = map[string]map[string]int{}
		s.readAuditMin = minute
	}
	m := s.readAudit[tokenID]
	if m == nil {
		m = map[string]int{}
		s.readAudit[tokenID] = m
	}
	if m["written"] >= readAuditPerMinute {
		m["dropped"]++
		if m["logged"] == 0 {
			m["logged"] = 1
			log.Printf("api: the read audit of token %s reached the limit of %d events per minute; the excess is dropped", tokenID, readAuditPerMinute)
		}
		return false
	}
	m["written"]++
	return true
}

// pruneReadAudit removes the read events that are older than the read
// retention. It runs at most once a minute (the timestamp guard): the
// delete is a write, and a polling client must not turn every read into a
// write.
func (s *Server) pruneReadAudit() {
	s.mu.Lock()
	if time.Since(s.lastReadPrune) < time.Minute {
		s.mu.Unlock()
		return
	}
	s.lastReadPrune = time.Now()
	s.mu.Unlock()

	cutoff := time.Now().UTC().Add(-readAuditRetention).Format(time.RFC3339)
	n, err := s.st.DeleteAuditReadOlder(cutoff)
	if err != nil {
		log.Printf("api: pruning the read events failed: %v", err)
		return
	}
	if n > 0 {
		log.Printf("api: %d read event(s) older than %s pruned", n, readAuditRetention)
	}
}
