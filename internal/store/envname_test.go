package store

import (
	"strings"
	"testing"
)

// The slug of a branch is the name of the environment in the URL, in the
// work directory and in the compose project: it must be short and safe.
func TestBranchSlug(t *testing.T) {
	cases := []struct {
		branch string
		want   string
	}{
		{"feature/x", "feature-x"},
		{"Feature/X", "feature-x"},
		{"feature_x", "feature-x"},
		{"a//b", "a-b"},
		{"--x--", "x"},
		{"main", "main"},
		{"release/1.2", "release-1-2"},
		{"", ""},
	}
	for _, tc := range cases {
		if got := BranchSlug(tc.branch); got != tc.want {
			t.Errorf("BranchSlug(%q) = %q, want %q", tc.branch, got, tc.want)
		}
	}
	// The slug is cut to 40 characters.
	long := strings.Repeat("a", 60)
	slug := BranchSlug(long)
	if len(slug) != 40 {
		t.Errorf("the slug of a long branch has %d characters, want 40", len(slug))
	}
	if slug != strings.Repeat("a", 40) {
		t.Errorf("the slug of a long branch = %q", slug)
	}
	// The cut does not leave a dash at the end.
	mixed := strings.Repeat("a-", 20) // 40 characters, the 40th is a dash
	slug = BranchSlug(mixed)
	if len(slug) != 39 || strings.HasSuffix(slug, "-") {
		t.Errorf("the slug of a long branch = %q (%d characters), want 39 without a dash", slug, len(slug))
	}
}

// The rules of a branch name: the rules of git for a reference name.
func TestValidBranch(t *testing.T) {
	valid := []string{"main", "feature/x", "fix-1", "a/b/c", "v1.2.3", "user/feature"}
	for _, b := range valid {
		if err := ValidBranch(b); err != nil {
			t.Errorf("ValidBranch(%q) = %v, want no error", b, err)
		}
	}
	invalid := []string{
		"",                       // empty
		"-branch",                // leading dash
		"a b",                    // whitespace
		"a\tb",                   // control character
		"a\nb",                   // control character
		"a\x01b",                 // control character
		"a..b",                   // two dots
		"a~b",                    // tilde
		"a^b",                    // caret
		"a:b",                    // colon
		"a?b",                    // question mark
		"a*b",                    // star
		"a[b",                    // bracket
		`a\b`,                    // backslash
		"a@{b",                   // at-brace
		"a/",                     // trailing slash
		"a.",                     // trailing dot
		"a.lock",                 // trailing .lock
		strings.Repeat("a", 201), // too long
	}
	for _, b := range invalid {
		if err := ValidBranch(b); err == nil {
			t.Errorf("ValidBranch(%q) = nil, want an error", b)
		}
	}
	// A branch of exactly 200 characters is valid.
	if err := ValidBranch(strings.Repeat("a", 200)); err != nil {
		t.Errorf("ValidBranch(200 characters) = %v, want no error", err)
	}
}

// The URL and the host of an environment: a branch environment has its own.
func TestEnvironmentURL(t *testing.T) {
	def := Environment{Project: "shop", Kind: "dev"}
	if got, want := def.URL("example.com"), "https://shop.dev.example.com"; got != want {
		t.Errorf("URL() = %q, want %q", got, want)
	}
	if got, want := def.Host("example.com"), "shop.dev.example.com"; got != want {
		t.Errorf("Host() = %q, want %q", got, want)
	}
	br := Environment{Project: "shop", Kind: "dev", Branch: "feature/x"}
	if got, want := br.Slug(), "feature-x"; got != want {
		t.Errorf("Slug() = %q, want %q", got, want)
	}
	if got, want := br.URL("example.com"), "https://shop.dev-feature-x.example.com"; got != want {
		t.Errorf("URL() = %q, want %q", got, want)
	}
	if got, want := br.Host("example.com"), "shop.dev-feature-x.example.com"; got != want {
		t.Errorf("Host() = %q, want %q", got, want)
	}
	// preview and beta keep their URL.
	for _, kind := range []string{"preview", "beta"} {
		e := Environment{Project: "shop", Kind: kind, Branch: "feature/x"}
		if got, want := e.URL("example.com"), "https://shop."+map[string]string{"preview": "prev", "beta": "beta"}[kind]+".example.com"; got != want {
			t.Errorf("URL() of a %s environment = %q, want %q", kind, got, want)
		}
	}
}
