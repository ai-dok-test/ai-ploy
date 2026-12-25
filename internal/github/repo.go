package github

// The repository state and the write credential of the agent path
// (spec 08 "Agent-Cockpit", §4.1 and §4.2).
//
// The platform computes the facts with its own App installation token —
// the answer stays valid when the write credential has expired. The write
// credential is an installation token with `contents: write`, limited to one
// repository; it is never written to the database, never to a file and never
// to a log.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// The limits of the facts endpoint (spec 08 §10): 100 branches, 100 tags,
// 50 commits and 50 pull requests per answer.
const (
	MaxBranches     = 100
	MaxTags         = 100
	MaxCommits      = 50
	MaxPullRequests = 50
)

// Branch is one branch of the repository.
type Branch struct {
	Name string `json:"name"`
	SHA  string `json:"sha"`
	Date string `json:"date,omitempty"`
}

// Tag is one tag of the repository.
type Tag struct {
	Name string `json:"name"`
	SHA  string `json:"sha"`
	Date string `json:"date,omitempty"`
	// Beta marks a beta tag (`v*-beta.*`) — the tag the beta environment
	// of the ladder resolves.
	Beta bool `json:"beta"`
}

// Commit is one commit of the repository.
type Commit struct {
	SHA     string `json:"sha"`
	Message string `json:"message"`
	Author  string `json:"author"`
	Date    string `json:"date"`
}

// PullRequest is one pull request of the repository.
type PullRequest struct {
	Number int    `json:"number"`
	Title  string `json:"title"`
	State  string `json:"state"`
	Head   string `json:"head"`
	Base   string `json:"base"`
}

// Repository is the identity of the repository.
type Repository struct {
	Owner         string `json:"owner"`
	Name          string `json:"name"`
	DefaultBranch string `json:"default_branch"`
	CloneURL      string `json:"clone_url,omitempty"`
}

// Facts is the state of the repository, computed by the platform.
type Facts struct {
	Repository     Repository    `json:"repository"`
	Branches       []Branch      `json:"branches"`
	Tags           []Tag         `json:"tags"`
	Commits        []Commit      `json:"commits"`
	PullRequests   []PullRequest `json:"pull_requests"`
	Truncated      bool          `json:"truncated"`
	InstallationID int64         `json:"installation_id"`
	AppConfigured  bool          `json:"app_configured"`
	FetchedAt      string        `json:"fetched_at"`
}

// ScopedToken mints an installation token with explicit permissions and an
// optional repository restriction. It is the write credential of the agent
// path: `contents: write` for exactly one repository.
//
// The token is **not** cached and **not** persisted — the caller holds it in
// memory and gives it to the agent; GitHub expires it with the installation
// token (about an hour).
//
// A refused exchange (the App is installed without the write permission)
// answers an error with the HTTP status of GitHub — the caller maps it to
// `github_write_scope_missing`.
func (c *Client) ScopedToken(ctx context.Context, installation int64, permissions map[string]string, repositories []string) (string, time.Time, error) {
	body := map[string]any{"permissions": permissions}
	if len(repositories) > 0 {
		body["repositories"] = repositories
	}
	encoded, err := json.Marshal(body)
	if err != nil {
		return "", time.Time{}, &Error{Op: "token_exchange", err: err}
	}
	jwt, err := c.signJWT(time.Now())
	if err != nil {
		return "", time.Time{}, err
	}
	endpoint := c.apiURL + "/app/installations/" + strconv.FormatInt(installation, 10) + "/access_tokens"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(encoded))
	if err != nil {
		return "", time.Time{}, &Error{Op: "token_exchange", err: err}
	}
	req.Header.Set("Authorization", "Bearer "+jwt)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.hc.Do(req)
	if err != nil {
		return "", time.Time{}, &Error{Op: "token_exchange", err: err}
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return "", time.Time{}, &Error{Op: "token_exchange", Status: resp.StatusCode, err: err}
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return "", time.Time{}, &Error{Op: "token_exchange", Status: resp.StatusCode, err: errors.New("token exchange refused")}
	}
	var out struct {
		Token     string `json:"token"`
		ExpiresAt string `json:"expires_at"`
	}
	if err := json.Unmarshal(data, &out); err != nil || out.Token == "" {
		return "", time.Time{}, &Error{Op: "token_exchange", Status: resp.StatusCode, err: errors.New("answer without token")}
	}
	expires := time.Now().Add(fallbackTTL)
	if t, perr := time.Parse(time.RFC3339, out.ExpiresAt); perr == nil {
		expires = t
	}
	return out.Token, expires, nil
}

// RepositoryFacts computes the state of the repository with the read-only
// installation token of the App (the same token as the deployment path — no
// new credential and no new permission).
//
// The lists are limited (100 branches, 100 tags, 50 commits, 50 pull
// requests); a list that fills its limit is cut and sets Truncated.
func (c *Client) RepositoryFacts(ctx context.Context, installation int64, owner, repo string) (*Facts, error) {
	token, err := c.InstallationToken(ctx, installation)
	if err != nil {
		return nil, err
	}
	base := c.apiURL + "/repos/" + url.PathEscape(owner) + "/" + url.PathEscape(repo)

	facts := &Facts{
		Repository:     Repository{Owner: owner, Name: repo, CloneURL: "https://github.com/" + owner + "/" + repo + ".git"},
		InstallationID: installation,
		FetchedAt:      time.Now().UTC().Format(time.RFC3339),
	}

	// The repository itself carries the default branch.
	var repoInfo struct {
		DefaultBranch string `json:"default_branch"`
	}
	if err := c.getJSON(ctx, token, base, &repoInfo); err != nil {
		return nil, err
	}
	facts.Repository.DefaultBranch = repoInfo.DefaultBranch

	// The commits come first: their dates are attached to the branches and
	// the tags with the same SHA.
	var commits []struct {
		SHA    string `json:"sha"`
		Commit struct {
			Message string `json:"message"`
			Author  struct {
				Name string `json:"name"`
				Date string `json:"date"`
			} `json:"author"`
		} `json:"commit"`
	}
	n, err := c.getJSONList(ctx, token, base+"/commits", map[string]string{"per_page": strconv.Itoa(MaxCommits)}, &commits)
	if err != nil {
		return nil, err
	}
	facts.Truncated = facts.Truncated || n >= MaxCommits
	dates := map[string]string{}
	for _, c := range commits {
		message := c.Commit.Message
		if i := strings.IndexByte(message, '\n'); i >= 0 {
			message = message[:i]
		}
		facts.Commits = append(facts.Commits, Commit{
			SHA:     c.SHA,
			Message: message,
			Author:  c.Commit.Author.Name,
			Date:    c.Commit.Author.Date,
		})
		dates[c.SHA] = c.Commit.Author.Date
	}

	var branches []struct {
		Name   string `json:"name"`
		Commit struct {
			SHA string `json:"sha"`
		} `json:"commit"`
	}
	n, err = c.getJSONList(ctx, token, base+"/branches", map[string]string{"per_page": strconv.Itoa(MaxBranches)}, &branches)
	if err != nil {
		return nil, err
	}
	facts.Truncated = facts.Truncated || n >= MaxBranches
	for _, b := range branches {
		facts.Branches = append(facts.Branches, Branch{Name: b.Name, SHA: b.Commit.SHA, Date: dates[b.Commit.SHA]})
	}

	var tags []struct {
		Name   string `json:"name"`
		Commit struct {
			SHA string `json:"sha"`
		} `json:"commit"`
	}
	n, err = c.getJSONList(ctx, token, base+"/tags", map[string]string{"per_page": strconv.Itoa(MaxTags)}, &tags)
	if err != nil {
		return nil, err
	}
	facts.Truncated = facts.Truncated || n >= MaxTags
	for _, t := range tags {
		facts.Tags = append(facts.Tags, Tag{
			Name: t.Name,
			SHA:  t.Commit.SHA,
			Date: dates[t.Commit.SHA],
			Beta: isBetaTag(t.Name),
		})
	}

	var pulls []struct {
		Number int    `json:"number"`
		Title  string `json:"title"`
		State  string `json:"state"`
		Head   struct {
			Ref string `json:"ref"`
		} `json:"head"`
		Base struct {
			Ref string `json:"ref"`
		} `json:"base"`
	}
	n, err = c.getJSONList(ctx, token, base+"/pulls", map[string]string{
		"state":    "open",
		"per_page": strconv.Itoa(MaxPullRequests),
	}, &pulls)
	if err != nil {
		return nil, err
	}
	facts.Truncated = facts.Truncated || n >= MaxPullRequests
	for _, p := range pulls {
		facts.PullRequests = append(facts.PullRequests, PullRequest{
			Number: p.Number,
			Title:  p.Title,
			State:  p.State,
			Head:   p.Head.Ref,
			Base:   p.Base.Ref,
		})
	}
	return facts, nil
}

// isBetaTag reports whether a tag is a beta tag of the ladder
// (`v*-beta.*`, spec 02 §Environments).
func isBetaTag(name string) bool {
	if !strings.HasPrefix(name, "v") {
		return false
	}
	return strings.Contains(strings.ToLower(name), "-beta.")
}

// getJSON calls a GitHub endpoint and decodes the answer.
func (c *Client) getJSON(ctx context.Context, token, endpoint string, out any) error {
	_, err := c.getJSONList(ctx, token, endpoint, nil, out)
	return err
}

// getJSONList calls a GitHub endpoint with query parameters and decodes the
// answer. It returns the number of the decoded elements — the caller
// compares it with its limit to see whether the list was cut.
func (c *Client) getJSONList(ctx context.Context, token, endpoint string, query map[string]string, out any) (int, error) {
	if len(query) > 0 {
		q := url.Values{}
		for k, v := range query {
			q.Set(k, v)
		}
		endpoint = endpoint + "?" + q.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return 0, &Error{Op: "request", err: err}
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := c.hc.Do(req)
	if err != nil {
		return 0, &Error{Op: "request", err: err}
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return 0, &Error{Op: "request", Status: resp.StatusCode, err: err}
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return 0, &Error{Op: "request", Status: resp.StatusCode, err: fmt.Errorf("github refused the request (HTTP %d)", resp.StatusCode)}
	}
	// Eine Antwort, die das Limit erreicht, ist abgeschnitten — sie wird
	// nicht stillschweigend dekodiert (das ergaebe einen kaputten JSON).
	if len(data) > maxResponseBytes {
		return 0, &Error{Op: "request", Status: resp.StatusCode, err: fmt.Errorf("%s: the answer is bigger than the limit of %d bytes", endpoint, maxResponseBytes)}
	}
	// A list is counted before it is decoded into the typed answer: the
	// caller compares the number with its limit to see whether the list
	// was cut.
	var raw []json.RawMessage
	if err := json.Unmarshal(data, &raw); err == nil {
		if err := json.Unmarshal(data, out); err != nil {
			return 0, &Error{Op: "request", Status: resp.StatusCode, err: fmt.Errorf("%s: the answer does not fit the expected shape (%v)", endpoint, err)}
		}
		return len(raw), nil
	}
	if err := json.Unmarshal(data, out); err != nil {
		return 0, &Error{Op: "request", Status: resp.StatusCode, err: fmt.Errorf("%s: the answer does not fit the expected shape (%v)", endpoint, err)}
	}
	return 0, nil
}
