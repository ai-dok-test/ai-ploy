package deploy

// Log text sources and caps of the log feature (phase D, spec 07 §4.4 and
// §10). The HTTP handlers live in internal/api/logs.go; this file owns the
// two text sources — the compose logs call of the pipeline for an
// environment and journalctl for the platform units — and the size caps.

import (
	"os/exec"
	"strconv"
	"strings"
)

// Limits of one log call (spec 07 §10): at most 5000 lines and 2 MiB of
// text. A larger output is cut from the front, the newest lines win.
const (
	MaxLogLines = 5000
	MaxLogBytes = 2 << 20
)

// CapLogText caps a log text to the newest maxLines lines and maxBytes
// bytes. The newest lines win: older lines are dropped from the front, and
// when the byte cap cuts, the text resumes at the next line start (no
// partial line at the top of the output). The bool reports whether anything
// was cut — it is the "truncated" field of spec 07 §4.4.
func CapLogText(s string, maxLines, maxBytes int) (string, bool) {
	truncated := false
	if maxLines < 1 {
		maxLines = 1
	}
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	if len(lines) > maxLines {
		lines = lines[len(lines)-maxLines:]
		truncated = true
	}
	text := strings.Join(lines, "\n")
	if len(text) > maxBytes {
		truncated = true
		// Keep the newest bytes; resume at a line start when there is one,
		// so the first line of the result is complete.
		cut := len(text) - maxBytes
		if i := strings.IndexByte(text[cut:], '\n'); i >= 0 {
			text = text[cut+i+1:]
		} else {
			text = text[cut:]
		}
	}
	return text, truncated
}

// platformUnits maps the validated source values of GET /v1/platform/logs
// to their systemd units. Only these fixed names are ever interpolated into
// the journalctl command: the API refuses every other source before the
// command is built, so no part of the argument list is caller-controlled
// beyond the validated since and tail values.
var platformUnits = map[string]string{
	"aiployd":         "aiployd.service",
	"caddy":           "caddy.service",
	"aiploy-firewall": "aiploy-firewall.service",
}

// PlatformUnit returns the systemd unit of a platform log source (spec 07
// §4.4). ok is false for every name outside the fixed set.
func PlatformUnit(source string) (string, bool) {
	unit, ok := platformUnits[source]
	return unit, ok
}

// JournalRunner runs the platform journal command and returns its combined
// output. It is a package variable so that the tests inject canned output;
// production runs the command directly with exec.Command — never a shell,
// so a value that slipped through validation could not gain meaning as
// shell syntax anyway.
var JournalRunner = func(name string, args ...string) (string, error) {
	out, err := exec.Command(name, args...).CombinedOutput()
	return string(out), err
}

// JournalLogs returns the platform log of a unit (spec 07 §4.4): the newest
// tail lines since the given RFC 3339 start time, in short-iso format. The
// arguments are fixed fragments; only the validated values are interpolated
// (the unit comes from platformUnits, the start time is formatted by Go as
// RFC 3339 and the line count is an integer).
func JournalLogs(unit, sinceRFC3339 string, tail int) (string, error) {
	args := []string{
		"-u", unit,
		"--since", sinceRFC3339,
		"-n", strconv.Itoa(tail),
		"--no-pager",
		"-o", "short-iso",
	}
	return JournalRunner("journalctl", args...)
}

// EnvLogText returns the raw runtime log text of an environment. It is a
// package variable so that the api tests inject canned compose output (the
// test hosts have no docker); production reads the existing compose logs
// call of the pipeline — base project or active slot — through Logs. The
// api handlers mask the raw text BEFORE capping it (a value cut by the byte
// cap must never survive partially), so the cap stays in the handler.
var EnvLogText = func(m *Manager, project, envKind, branch, service string, tail int) (string, error) {
	return m.Logs(project, envKind, branch, service, tail)
}
