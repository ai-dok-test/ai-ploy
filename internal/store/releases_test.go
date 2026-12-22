package store

import (
	"path/filepath"
	"strings"
	"testing"
)

// The stable-tag rule of spec 07 §4.2: a "v" and numbers, no pre-release
// suffix, no build metadata, no bare version without "v".
func TestIsStableTag(t *testing.T) {
	cases := []struct {
		tag  string
		want bool
	}{
		{"v1.2.3", true},
		{"v10", true},
		{"v1", true},
		{"v1.2.3-beta.1", false}, // pre-release suffix
		{"v1.2.3-rc1", false},    // pre-release suffix
		{"1.2.3", false},         // no "v"
		{"vv1", false},           // not a version
		{"v", false},
		{"v1.2.3+build.5", false}, // build metadata
		{"beta-v1", false},
		{"", false},
	}
	for _, tc := range cases {
		if got := IsStableTag(tc.tag); got != tc.want {
			t.Errorf("IsStableTag(%q) = %v, want %v", tc.tag, got, tc.want)
		}
	}
}

// ParseReleases reads the for-each-ref format of the beta reconciler:
// refname, object name, peeled object name, creator date — tab separated.
// Annotated tags are peeled to the commit, non-stable tags are left out and
// the list is sorted newest creation date first.
func TestParseReleases(t *testing.T) {
	// The fixture mirrors `git for-each-ref` over a repository with a
	// lightweight tag, an annotated tag and two beta tags. The annotated
	// tag is the newest and peels to its commit.
	out := strings.Join([]string{
		// tag → object → peeled (empty for lightweight) → creator date
		"v1.0.0\t1111111111111111111111111111111111111111\t\t1700000000",
		"v1.2.3\t2222222222222222222222222222222222222222\t3333333333333333333333333333333333333333\t1700005000",
		"v1.2.3-beta.1\t4444444444444444444444444444444444444444\t\t1700006000",
		"v1.2.3-rc1\t5555555555555555555555555555555555555555\t\t1700007000",
		"1.2.3\t6666666666666666666666666666666666666666\t\t1700008000",
	}, "\n")
	releases := ParseReleases(out)
	if len(releases) != 2 {
		t.Fatalf("got %d release(s), want 2 (the beta tags and the bare version stay out): %v", len(releases), releases)
	}
	if releases[0].Tag != "v1.2.3" {
		t.Errorf("first release = %v, want v1.2.3 (newest creation date)", releases[0])
	}
	if releases[0].SHA != "3333333333333333333333333333333333333333" {
		t.Errorf("sha = %v, want the peeled commit of the annotated tag", releases[0].SHA)
	}
	if releases[0].CreatedAt != "2023-11-14T23:36:40Z" {
		t.Errorf("created_at = %v, want the tag creation date as RFC 3339", releases[0].CreatedAt)
	}
	if releases[1].Tag != "v1.0.0" || releases[1].SHA != "1111111111111111111111111111111111111111" {
		t.Errorf("second release = %v, want v1.0.0 with its own commit (lightweight tag)", releases[1])
	}
}

// Tags with the same creation date keep the input order: the output stays
// deterministic.
func TestParseReleasesEqualDatesKeepOrder(t *testing.T) {
	out := strings.Join([]string{
		"v1.0.0\t1111111111111111111111111111111111111111\t\t1700000000",
		"v1.0.1\t2222222222222222222222222222222222222222\t\t1700000000",
	}, "\n")
	releases := ParseReleases(out)
	if len(releases) != 2 || releases[0].Tag != "v1.0.0" || releases[1].Tag != "v1.0.1" {
		t.Errorf("releases = %v, want the input order", releases)
	}
}

// Empty and malformed input yield an empty list, never an error.
func TestParseReleasesEmptyAndMalformed(t *testing.T) {
	for _, out := range []string{"", "\n", "garbage", "only\tthree\tfields\t"} {
		if releases := ParseReleases(out); len(releases) != 0 {
			t.Errorf("ParseReleases(%q) = %v, want none", out, releases)
		}
	}
}

// TestCountActiveClientCertificates: the precondition of the guarded
// switch (spec 07 §4.1.2) counts only certificates that are neither
// revoked nor expired.
func TestCountActiveClientCertificates(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(filepath.Join(dir, "db.sqlite"), filepath.Join(dir, "master.key"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	now := "2026-12-22T13:00:00Z"
	if n, err := st.CountActiveClientCertificates(now); err != nil || n != 0 {
		t.Fatalf("empty store: n=%d err=%v", n, err)
	}
	tok, _, _ := st.NewToken("agent", "agent", "")
	tokRow, _ := st.TokenByFull(tok)
	mk := func(id, notAfter string, revoked bool) {
		t.Helper()
		c := ClientCert{Serial: "AB" + id, TokenID: tokRow.ID, Label: "t", Fingerprint: "fp", IssuedAt: "2026-12-22T12:00:00Z", NotAfter: notAfter}
		if _, err := st.EnrollClientCert(c); err != nil {
			t.Fatalf("enroll: %v", err)
		}
		if revoked {
			if _, err := st.RevokeClientCert(c.Serial); err != nil {
				t.Fatal(err)
			}
		}
	}
	mk("01", "2027-01-01T00:00:00Z", false) // active
	mk("02", "2027-01-01T00:00:00Z", true)  // revoked
	mk("03", "2026-01-01T00:00:00Z", false) // expired
	mk("04", "", false)                     // no expiry: active
	if n, err := st.CountActiveClientCertificates(now); err != nil || n != 2 {
		t.Fatalf("n=%d err=%v, want 2 (one active, one without expiry)", n, err)
	}
}
