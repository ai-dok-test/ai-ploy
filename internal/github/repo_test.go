package github

// The repository facts and the write credential of the agent path
// (spec 08 §4.1 and §4.2).

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// mockRepoAPI is the mock of the GitHub API for the facts and the write
// credential: it answers the token exchange and the four list endpoints and
// records every request.
type mockRepoAPI struct {
	*httptest.Server
	mu       sync.Mutex
	requests []recordedRequest
	// exchangeStatus is the status of the token exchange (0 = normal).
	exchangeStatus int
	// exchangeBody is the body of the token exchange answer.
	exchangeBody string
}

func newMockRepoAPI(t *testing.T) *mockRepoAPI {
	t.Helper()
	m := &mockRepoAPI{}
	m.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := ""
		if r.Body != nil {
			buf := make([]byte, 8192)
			n, _ := r.Body.Read(buf)
			body = string(buf[:n])
		}
		m.mu.Lock()
		m.requests = append(m.requests, recordedRequest{method: r.Method, path: r.URL.Path, auth: r.Header.Get("Authorization"), body: body})
		exchangeStatus, exchangeBody := m.exchangeStatus, m.exchangeBody
		m.mu.Unlock()

		switch {
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/access_tokens"):
			if exchangeStatus != 0 {
				w.WriteHeader(exchangeStatus)
				fmt.Fprint(w, `{"message":"Resource not accessible by integration"}`)
				return
			}
			if exchangeBody == "" {
				exchangeBody = fmt.Sprintf(`{"token":"ghs_write_token","expires_at":%q}`, time.Now().Add(time.Hour).UTC().Format(time.RFC3339))
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			fmt.Fprint(w, exchangeBody)
		case r.URL.Path == "/repos/acme/shop":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"default_branch":"main"}`)
		case r.URL.Path == "/repos/acme/shop/branches":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `[{"name":"main","commit":{"sha":"aaa"}},{"name":"feature/x","commit":{"sha":"bbb"}}]`)
		case r.URL.Path == "/repos/acme/shop/tags":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `[{"name":"v1.2.3","commit":{"sha":"aaa"}},{"name":"v1.3.0-beta.1","commit":{"sha":"bbb"}}]`)
		case r.URL.Path == "/repos/acme/shop/commits":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `[{"sha":"aaa","commit":{"message":"first line\nsecond line","author":{"name":"Ada","date":"2026-12-20T08:00:00Z"}}}]`)
		case r.URL.Path == "/repos/acme/shop/pulls":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `[{"number":12,"title":"Feature","state":"open","head":{"ref":"feature/x"},"base":{"ref":"main"}}]`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(m.Close)
	return m
}

// setExchangeStatus makes the mock refuse the token exchange with the
// given status (the App without the write permission).
func (m *mockRepoAPI) setExchangeStatus(status int) {
	m.mu.Lock()
	m.exchangeStatus = status
	m.mu.Unlock()
}

// lastExchange returns the recorded body of the last token exchange.
func (m *mockRepoAPI) lastExchange() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := len(m.requests) - 1; i >= 0; i-- {
		if m.requests[i].method == http.MethodPost && strings.HasSuffix(m.requests[i].path, "/access_tokens") {
			return m.requests[i].body
		}
	}
	return ""
}

// TestScopedTokenAsksForTheWriteScope: the write credential asks GitHub for
// contents:write and limits the token to the one repository.
func TestScopedTokenAsksForTheWriteScope(t *testing.T) {
	m := newMockRepoAPI(t)
	c := newTestClient(t, m.URL)
	tok, expires, err := c.ScopedToken(context.Background(), 789,
		map[string]string{"contents": "write"}, []string{"acme/shop"})
	if err != nil {
		t.Fatalf("scoped token: %v", err)
	}
	if tok != "ghs_write_token" {
		t.Errorf("token = %q, want ghs_write_token", tok)
	}
	if !expires.After(time.Now()) {
		t.Errorf("expiry %s is not in the future", expires)
	}
	body := m.lastExchange()
	if !strings.Contains(body, `"contents":"write"`) {
		t.Errorf("the exchange does not ask for contents:write: %s", body)
	}
	if !strings.Contains(body, `"repositories":["acme/shop"]`) {
		t.Errorf("the exchange does not limit the token to the repository: %s", body)
	}
}

// TestScopedTokenRefused: a refused exchange answers an error with the
// status of GitHub — the caller maps it to github_write_scope_missing.
func TestScopedTokenRefused(t *testing.T) {
	m := newMockRepoAPI(t)
	m.setExchangeStatus(http.StatusUnprocessableEntity)
	c := newTestClient(t, m.URL)
	_, _, err := c.ScopedToken(context.Background(), 789,
		map[string]string{"contents": "write"}, []string{"acme/shop"})
	if err == nil {
		t.Fatal("the refused exchange answered no error")
	}
	gerr, ok := err.(*Error)
	if !ok {
		t.Fatalf("error %v is not a *github.Error", err)
	}
	if gerr.Status != http.StatusUnprocessableEntity {
		t.Errorf("status = %d, want 422", gerr.Status)
	}
}

// TestRepositoryFacts: the platform computes the state of the repository
// with its own installation token; the lists carry the limits and the beta
// tag is marked.
func TestRepositoryFacts(t *testing.T) {
	m := newMockRepoAPI(t)
	c := newTestClient(t, m.URL)
	facts, err := c.RepositoryFacts(context.Background(), 789, "acme", "shop")
	if err != nil {
		t.Fatalf("repository facts: %v", err)
	}
	if facts.Repository.DefaultBranch != "main" {
		t.Errorf("default branch = %q, want main", facts.Repository.DefaultBranch)
	}
	if len(facts.Branches) != 2 || facts.Branches[0].Name != "main" {
		t.Errorf("branches = %+v", facts.Branches)
	}
	if facts.Branches[0].Date != "2026-12-20T08:00:00Z" {
		t.Errorf("the date of the branch is missing: %+v", facts.Branches[0])
	}
	if len(facts.Tags) != 2 {
		t.Fatalf("tags = %+v", facts.Tags)
	}
	if facts.Tags[0].Beta {
		t.Error("the stable tag v1.2.3 is marked as a beta tag")
	}
	if !facts.Tags[1].Beta {
		t.Error("the beta tag v1.3.0-beta.1 is not marked as a beta tag")
	}
	if len(facts.Commits) != 1 || facts.Commits[0].Message != "first line" {
		t.Errorf("commits = %+v", facts.Commits)
	}
	if len(facts.PullRequests) != 1 || facts.PullRequests[0].Number != 12 {
		t.Errorf("pull requests = %+v", facts.PullRequests)
	}
	if facts.Truncated {
		t.Error("the lists are not cut, but truncated is set")
	}
	if facts.InstallationID != 789 {
		t.Errorf("installation id = %d, want 789", facts.InstallationID)
	}
	if facts.FetchedAt == "" {
		t.Error("the answer carries no timestamp")
	}
}

// TestRepositoryFactsUsesTheReadToken: the facts are computed with the
// read-only token of the deployment path — no new credential.
func TestRepositoryFactsUsesTheReadToken(t *testing.T) {
	m := newMockRepoAPI(t)
	c := newTestClient(t, m.URL)
	if _, err := c.RepositoryFacts(context.Background(), 789, "acme", "shop"); err != nil {
		t.Fatalf("repository facts: %v", err)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, req := range m.requests {
		if req.method == http.MethodPost && strings.HasSuffix(req.path, "/access_tokens") {
			if !strings.Contains(req.body, `"contents":"read"`) {
				t.Errorf("the exchange does not ask for contents:read: %s", req.body)
			}
		}
	}
}

// TestBigAnswerIsDecoded: die Antwort des echten GitHub (die Liste der
// Commits) ist groesser als 64 KiB — sie muss dekodiert werden und nicht
// abgeschnitten (der Drill gegen das echte GitHub fand das).
func TestBigAnswerIsDecoded(t *testing.T) {
	big := strings.Repeat("x", 300<<10)
	m := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(r.URL.Path, "/access_tokens"):
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			fmt.Fprintf(w, `{"token":"ghs_mock_token","expires_at":%q}`, time.Now().Add(time.Hour).UTC().Format(time.RFC3339))
		case strings.HasSuffix(r.URL.Path, "/commits"):
			fmt.Fprintf(w, `[{"sha":"aaa","commit":{"message":"%s","author":{"name":"A","date":"2026-12-25T10:00:00Z"}}}]`, big)
		case r.URL.Path == "/repos/acme/shop":
			fmt.Fprint(w, `{"default_branch":"main"}`)
		default:
			fmt.Fprint(w, `[]`)
		}
	}))
	defer m.Close()
	c := newTestClient(t, m.URL)
	facts, err := c.RepositoryFacts(context.Background(), 789, "acme", "shop")
	if err != nil {
		t.Fatalf("die grosse Antwort wurde nicht dekodiert: %v", err)
	}
	if len(facts.Commits) != 1 || len(facts.Commits[0].Message) != len(big) {
		t.Fatalf("die Commits sind unvollstaendig: %+v", len(facts.Commits))
	}
}

// TestIsBetaTag: the beta tags of the ladder are the v*-beta.* ones.
func TestIsBetaTag(t *testing.T) {
	for name, want := range map[string]bool{
		"v1.2.3":        false,
		"v1.3.0-beta.1": true,
		"v2.0.0-BETA.2": true,
		"release-1.0":   false,
		"v0.1.0-rc.1":   false,
	} {
		if got := isBetaTag(name); got != want {
			t.Errorf("isBetaTag(%q) = %v, want %v", name, got, want)
		}
	}
}

// TestFactsJSONShape: the answer of the facts endpoint carries the fields
// of the contract (spec 08 §4.1).
func TestFactsJSONShape(t *testing.T) {
	facts := &Facts{
		Repository:     Repository{Owner: "acme", Name: "shop", DefaultBranch: "main"},
		Branches:       []Branch{{Name: "main", SHA: "aaa"}},
		Tags:           []Tag{{Name: "v1.2.3", SHA: "aaa"}},
		Commits:        []Commit{{SHA: "aaa"}},
		PullRequests:   []PullRequest{{Number: 12}},
		InstallationID: 789,
		AppConfigured:  true,
		FetchedAt:      "2026-12-25T10:00:00Z",
	}
	data, err := json.Marshal(facts)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"installation_id":789`, `"app_configured":true`, `"fetched_at"`, `"pull_requests"`, `"truncated"`} {
		if !strings.Contains(string(data), want) {
			t.Errorf("the answer lacks %s: %s", want, data)
		}
	}
}
