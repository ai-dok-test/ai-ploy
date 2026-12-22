package deploy

// Tests of the log feature (phase D, spec 07 §4.4): the journalctl argument
// vector is built from fixed fragments, the platform sources map to fixed
// units, and the caps of §10 keep the newest lines.
//
// No real journalctl or docker runs: the runners are replaced for the
// duration of every test.

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
)

// TestJournalLogsArgumentVector pins the exact argument vector of the
// journalctl call: the unit names are fixed and only the validated since
// and tail values are interpolated. A caller can never smuggle an option
// into the list.
func TestJournalLogsArgumentVector(t *testing.T) {
	old := JournalRunner
	var gotName string
	var gotArgs []string
	JournalRunner = func(name string, args ...string) (string, error) {
		gotName = name
		gotArgs = append([]string{}, args...)
		return "2026-12-22T12:00:00+01:00 test-03 aiployd[1]: ok\n", nil
	}
	t.Cleanup(func() { JournalRunner = old })

	out, err := JournalLogs("caddy.service", "2026-01-01T00:00:00Z", 500)
	if err != nil {
		t.Fatalf("JournalLogs: %v", err)
	}
	if !strings.Contains(out, "ok") {
		t.Errorf("output = %q, want the canned output", out)
	}
	if gotName != "journalctl" {
		t.Errorf("command = %q, want journalctl", gotName)
	}
	want := []string{
		"-u", "caddy.service",
		"--since", "2026-01-01T00:00:00Z",
		"-n", "500",
		"--no-pager",
		"-o", "short-iso",
	}
	if !reflect.DeepEqual(gotArgs, want) {
		t.Errorf("args = %v, want %v", gotArgs, want)
	}
}

// TestPlatformUnit pins the fixed mapping of the API source values to the
// systemd units; everything else is refused (the API answers 400 before a
// command is built).
func TestPlatformUnit(t *testing.T) {
	want := map[string]string{
		"aiployd":         "aiployd.service",
		"caddy":           "caddy.service",
		"aiploy-firewall": "aiploy-firewall.service",
	}
	for source, unit := range want {
		got, ok := PlatformUnit(source)
		if !ok || got != unit {
			t.Errorf("PlatformUnit(%q) = %q, %v; want %q, true", source, got, ok, unit)
		}
	}
	for _, source := range []string{"", "evil", "aiployd.service", "aiployd; rm -rf /", "AIPLOYD"} {
		if _, ok := PlatformUnit(source); ok {
			t.Errorf("PlatformUnit(%q) accepted, want refused", source)
		}
	}
}

// TestCapLogTextLineAndByteCaps checks the caps of §10: at most the given
// number of lines and 2 MiB of text, the newest lines win, truncated
// reports what was cut.
func TestCapLogTextLineAndByteCaps(t *testing.T) {
	// Line cap: the newest lines are kept.
	lines := make([]string, 0, 10)
	for i := 1; i <= 10; i++ {
		lines = append(lines, strings.Repeat("a", 8)+string(rune('0'+i)))
	}
	text, truncated := CapLogText(strings.Join(lines, "\n"), 3, 1<<20)
	if !truncated {
		t.Error("truncated is not set although lines were cut")
	}
	if got := strings.Split(text, "\n"); len(got) != 3 || got[2] != lines[9] || got[0] != lines[7] {
		t.Errorf("text = %q, want the newest three lines", text)
	}
	// No cut, no flag.
	if text, truncated = CapLogText(lines[0], 10, 1<<20); truncated || text != lines[0] {
		t.Errorf("CapLogText of a short text = %q, %v", text, truncated)
	}
	// Byte cap: the text resumes at a line start and keeps the newest bytes.
	long := strings.Repeat("x", 1000) + "\n" + strings.Repeat("y", 1000) + "\n" + "tail-line\n"
	text, truncated = CapLogText(long, 100, 1100)
	if !truncated {
		t.Error("truncated is not set although the size cap cut the output")
	}
	if len(text) > 1100 {
		t.Errorf("text is %d bytes, want at most 1100", len(text))
	}
	if !strings.HasSuffix(text, "tail-line") {
		t.Errorf("text = %q, want the newest line kept at the end", text)
	}
	if !strings.HasPrefix(text, "y") && text != "tail-line" {
		t.Errorf("text starts inside a line: %q", text[:20])
	}
	// A single line longer than the cap keeps its newest bytes.
	huge := strings.Repeat("z", 5000)
	text, truncated = CapLogText(huge, 10, 1000)
	if !truncated || len(text) != 1000 || text != strings.Repeat("z", 1000) {
		t.Errorf("huge line not cut to its newest bytes: len=%d truncated=%v", len(text), truncated)
	}
}

// TestEnvLogCaps runs the environment log source and the caps the way the
// API handler does (raw source text, then CapLogText): a canned output with
// more lines and bytes than requested is capped to the newest lines and at
// most MaxLogBytes. (In production the sources cap themselves — docker
// compose logs --tail and journalctl -n — but a multi-service stack can
// still return more lines than requested, one tail per service.)
func TestEnvLogCaps(t *testing.T) {
	f := setupPipeline(t)
	f.seed("shop", "dev", "ready")

	oldSource := EnvLogText
	EnvLogText = func(m *Manager, project, envKind, branch, service string, tail int) (string, error) {
		var b strings.Builder
		for i := 1; i <= 50; i++ {
			fmt.Fprintf(&b, "log-line-%03d\n", i)
		}
		return b.String(), nil
	}
	t.Cleanup(func() { EnvLogText = oldSource })

	raw, err := EnvLogText(f.mgr, "shop", "dev", "", "", 3)
	if err != nil {
		t.Fatalf("EnvLogText: %v", err)
	}
	text, truncated := CapLogText(raw, 3, MaxLogBytes)
	got := strings.Split(text, "\n")
	if len(got) != 3 || got[2] != "log-line-050" || got[0] != "log-line-048" {
		t.Errorf("text = %q, want the newest three lines", text)
	}
	if !truncated {
		t.Error("truncated is not set although the line cap cut the output")
	}

	// The size cap: an output of about 4 MiB is cut to at most 2 MiB, the
	// newest line stays at the end.
	EnvLogText = func(m *Manager, project, envKind, branch, service string, tail int) (string, error) {
		var b strings.Builder
		for i := 1; i <= 4000; i++ {
			b.WriteString(strings.Repeat("a", 999) + "\n")
		}
		b.WriteString("last-line\n")
		return b.String(), nil
	}
	raw, err = EnvLogText(f.mgr, "shop", "dev", "", "", MaxLogLines)
	if err != nil {
		t.Fatalf("EnvLogText: %v", err)
	}
	text, truncated = CapLogText(raw, MaxLogLines, MaxLogBytes)
	if len(text) > MaxLogBytes {
		t.Errorf("text is %d bytes, want at most %d", len(text), MaxLogBytes)
	}
	if !truncated {
		t.Error("truncated is not set although the size cap cut the output")
	}
	if !strings.HasSuffix(text, "last-line") {
		t.Error("the newest line is not kept")
	}
}
