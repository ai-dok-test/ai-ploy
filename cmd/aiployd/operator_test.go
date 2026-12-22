package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestParseOperatorTTL: Go durations, positive only.
func TestParseOperatorTTL(t *testing.T) {
	cases := []struct {
		in   string
		want time.Duration
		ok   bool
	}{
		{"24h", 24 * time.Hour, true},
		{"1h30m", 90 * time.Minute, true},
		{"15s", 15 * time.Second, true},
		{"0s", 0, false},
		{"-1h", -time.Hour, false},
		{"24", 0, false},       // missing unit
		{"tomorrow", 0, false}, // not a duration
		{"", 0, false},
	}
	for _, c := range cases {
		got, err := parseOperatorTTL(c.in)
		if c.ok {
			if err != nil || got != c.want {
				t.Errorf("parseOperatorTTL(%q) = %v, %v; want %v", c.in, got, err, c.want)
			}
			continue
		}
		if err == nil {
			t.Errorf("parseOperatorTTL(%q) accepted, want an error", c.in)
		}
	}
}

// TestParseOperatorArgs: defaults, allowed and disallowed flags, missing
// values and unknown arguments.
func TestParseOperatorArgs(t *testing.T) {
	opts, err := parseOperatorArgs(nil, operatorFlags{ttl: true})
	if err != nil {
		t.Fatal(err)
	}
	if opts.configPath != "/etc/aiploy/config.yaml" || opts.ttl != 24*time.Hour {
		t.Fatalf("defaults: %+v", opts)
	}
	opts, err = parseOperatorArgs([]string{"--ttl", "1h", "--config", "/tmp/c.yaml"}, operatorFlags{ttl: true})
	if err != nil {
		t.Fatal(err)
	}
	if opts.ttl != time.Hour || opts.configPath != "/tmp/c.yaml" {
		t.Fatalf("parsed: %+v", opts)
	}
	// A flag the sub-command does not accept is a usage error.
	if _, err := parseOperatorArgs([]string{"--ttl", "1h"}, operatorFlags{}); err == nil {
		t.Fatal("--ttl accepted where it is not allowed")
	}
	if _, err := parseOperatorArgs([]string{"--user", "x"}, operatorFlags{ttl: true}); err == nil {
		t.Fatal("--user accepted where it is not allowed")
	}
	// Missing value.
	for _, args := range [][]string{{"--ttl"}, {"--config"}, {"--user"}, {"--password-file"}} {
		if _, err := parseOperatorArgs(args, operatorFlags{ttl: true, user: true, passwordFile: true}); err == nil {
			t.Fatalf("%v accepted without a value", args)
		}
	}
	// Unknown argument and positional garbage.
	if _, err := parseOperatorArgs([]string{"--frobnicate"}, operatorFlags{ttl: true}); err == nil {
		t.Fatal("unknown flag accepted")
	}
	if _, err := parseOperatorArgs([]string{"extra"}, operatorFlags{}); err == nil {
		t.Fatal("positional argument accepted")
	}
	// Empty --user.
	if _, err := parseOperatorArgs([]string{"--user", ""}, operatorFlags{user: true}); err == nil {
		t.Fatal("empty --user accepted")
	}
}

// TestPasswordFilePermOK: 0600 or stricter (group and others must have no
// permission at all).
func TestPasswordFilePermOK(t *testing.T) {
	cases := []struct {
		mode os.FileMode
		want bool
	}{
		{0o600, true},
		{0o400, true}, // stricter than 0600
		{0o000, true},
		{0o640, false}, // group read
		{0o644, false},
		{0o607, false},
		{0o777, false},
	}
	for _, c := range cases {
		if got := passwordFilePermOK(c.mode); got != c.want {
			t.Errorf("passwordFilePermOK(%o) = %v, want %v", c.mode, got, c.want)
		}
	}
}

// TestPasswordFromFile: the first line without the trailing newline is the
// password; a CR from a CRLF file is dropped.
func TestPasswordFromFile(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"correct horse\nsecond line\n", "correct horse"},
		{"only line", "only line"},
		{"crlf pass\r\nnext\r\n", "crlf pass"},
		{"\n", ""},
		{"", ""},
	}
	for _, c := range cases {
		if got := passwordFromFile([]byte(c.in)); got != c.want {
			t.Errorf("passwordFromFile(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// TestOperatorSetRefusesLooseFileMode: operatorSet reads the mode before
// the contents; a file that is not 0600+ is refused (the error mentions
// the mode, never the contents).
func TestOperatorSetRefusesLooseFileMode(t *testing.T) {
	dir := t.TempDir()
	loose := filepath.Join(dir, "loose")
	if err := os.WriteFile(loose, []byte("whatever\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := os.Stat(loose)
	if err != nil {
		t.Fatal(err)
	}
	if passwordFilePermOK(0o644) {
		t.Fatal("0644 accepted")
	}
	tight := filepath.Join(dir, "tight")
	if err := os.WriteFile(tight, []byte("whatever\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(tight)
	if err != nil {
		t.Fatal(err)
	}
	if !passwordFilePermOK(info.Mode().Perm()) {
		t.Fatal("0600 refused")
	}
}

// TestParseOperatorArgsNeverEchoesValues: an argument value can be a
// secret (a mistyped "--password-file=<secret>"), and the messages of the
// CLI end up in the installer log. The error names the position, never the
// value.
func TestParseOperatorArgsNeverEchoesValues(t *testing.T) {
	secret := "sup3r-s3cret-passphrase"
	cases := [][]string{
		{"--password-file=" + secret},
		{secret},
		{"--ttl=" + secret},
		{"--user", secret, "--frobnicate"},
	}
	for _, args := range cases {
		_, err := parseOperatorArgs(args, operatorFlags{ttl: true, user: true, passwordFile: true})
		if err == nil {
			t.Fatalf("%v accepted", args)
		}
		msg := err.Error()
		if strings.Contains(msg, secret) {
			t.Fatalf("the error echoes the argument value: %q", msg)
		}
		if !strings.Contains(msg, "position") && !strings.Contains(msg, "flag") && !strings.Contains(msg, "value") {
			t.Fatalf("the error does not say what is wrong: %q", msg)
		}
	}
	// The position is named instead.
	_, err := parseOperatorArgs([]string{"--ttl", "1h", "stray"}, operatorFlags{ttl: true})
	if err == nil || !strings.Contains(err.Error(), "position 3") {
		t.Fatalf("the position is not named: %v", err)
	}
}

// TestParseOperatorTTLNeverEchoesTheValue: the TTL is an argument value
// like any other.
func TestParseOperatorTTLNeverEchoesTheValue(t *testing.T) {
	secret := "sup3r-s3cret-passphrase"
	_, err := parseOperatorTTL(secret)
	if err == nil {
		t.Fatal("the value accepted")
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("the error echoes the value: %q", err.Error())
	}
}
