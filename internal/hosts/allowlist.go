package hosts

// Path allowlist for requests to an attached host (phase D, spec 07 §4.7):
// only the method + path patterns of spec 02 and spec 07 may be proxied.
// No address from the browser is ever a target — Do takes a host id and a
// path, never a URL — and a refused request never opens a connection.

import (
	"net/url"
	"strings"
)

// MaxQueryBytes caps the query string of a proxied request.
const MaxQueryBytes = 2048

// allowedMethods are the methods the projects subtree accepts.
var allowedMethods = map[string]bool{
	"GET": true, "POST": true, "PUT": true, "PATCH": true, "DELETE": true,
}

// Allowed reports whether method+path+query may be sent to an attached
// host. The allowlist works on the decoded path; anything that does not
// start with /v1/, carries a dot segment, an encoded separator, control
// characters, a trailing slash or an oversized query is refused before any
// pattern is matched.
func Allowed(method, rawPath string, query url.Values) bool {
	method = strings.ToUpper(method)
	if len(query.Encode()) > MaxQueryBytes {
		return false
	}
	for _, v := range query {
		for _, val := range v {
			if hasControl(val) {
				return false
			}
		}
	}
	// Encoded separators must not smuggle path structure past the segment
	// checks below.
	lower := strings.ToLower(rawPath)
	if strings.Contains(lower, "%2f") || strings.Contains(lower, "%5c") {
		return false
	}
	if hasControl(rawPath) {
		return false
	}
	decoded, err := url.PathUnescape(rawPath)
	if err != nil {
		return false
	}
	if strings.Contains(decoded, "\\") || hasControl(decoded) {
		return false
	}
	segs := strings.Split(decoded, "/")
	// segs[0] is "" (the path starts with /); every other segment must be
	// non-empty (no //, no trailing slash) and no dot segment.
	if len(segs) < 3 || segs[0] != "" {
		return false
	}
	for _, s := range segs[1:] {
		if s == "" || s == "." || s == ".." {
			return false
		}
	}
	if segs[1] != "v1" {
		return false
	}
	rest := segs[2:]
	switch rest[0] {
	case "whoami", "health", "overview", "audit", "hosts":
		return method == "GET" && len(rest) == 1
	case "projects":
		// The full project subtree incl. environments, deployments, secrets
		// and backups (the dashboard operates a project there as here) —
		// except the GitHub registration of that host: PUT/DELETE of the
		// installation stays operator-only ON the attached host, the
		// dashboard only reads.
		if method != "GET" {
			for _, s := range rest {
				if s == "github" {
					return false
				}
			}
		}
		return allowedMethods[method]
	case "deployments":
		// GET the deployment and its logs, POST cancel (spec 02): a cancel
		// is a write and never a GET.
		if len(rest) == 2 {
			return method == "GET"
		}
		if len(rest) != 3 {
			return false
		}
		switch rest[2] {
		case "logs":
			return method == "GET"
		case "cancel":
			return method == "POST"
		}
		return false
	case "tokens":
		if method == "GET" && len(rest) == 1 {
			return true
		}
		if len(rest) == 1 && method == "POST" {
			return true
		}
		return len(rest) == 2 && method == "DELETE"
	case "mtls":
		if len(rest) == 2 && method == "GET" && rest[1] == "certs" {
			return true
		}
		if len(rest) == 2 && method == "POST" && (rest[1] == "enroll-tokens" || rest[1] == "renew") {
			return true
		}
		return len(rest) == 3 && method == "DELETE" && rest[1] == "certs"
	case "settings":
		// Read-only: the guarded switch of an attached host needs the
		// browser to confirm under that host's new configuration.
		if method != "GET" {
			return false
		}
		return len(rest) == 1 || (len(rest) == 2 && rest[1] == "pending")
	case "platform":
		return method == "GET" && len(rest) == 2 && rest[1] == "logs"
	case "metrics":
		return method == "GET" && len(rest) >= 2
	}
	// Everything else — among it /v1/github-app (registration exists only on
	// the local host) and any nesting under /v1/hosts — is refused.
	return false
}

// hasControl reports whether the string carries control characters.
func hasControl(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}
