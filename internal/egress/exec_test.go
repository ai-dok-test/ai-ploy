package egress

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// The executor: idempotency pairs (-C with -I fallback), tolerated errors
// and the counting of state changes.

type fakeExec struct {
	calls []string
	// failing maps the rendered command to an error (one-shot).
	failing map[string]error
}

func (f *fakeExec) Run(ctx context.Context, bin string, args []string) (string, error) {
	line := bin + " " + strings.Join(args, " ")
	if err, ok := f.failing[line]; ok {
		delete(f.failing, line)
		f.calls = append(f.calls, line+" -> "+err.Error())
		return "", err
	}
	f.calls = append(f.calls, line)
	return "", nil
}

func TestApplyCountsOnlyStateChanges(t *testing.T) {
	f := &fakeExec{failing: map[string]error{
		// The check fails (the jump is absent), so the insert runs.
		"iptables -w -C AIPLOY-ENV -s 10.0.0.0/8 -j AIPLOY-ENV-x": errors.New("iptables: Bad rule"),
	}}
	cmds := []Command{
		{Bin: "iptables", Args: []string{"-w", "-N", "AIPLOY-ENV-x"}, IgnoreError: true}, // created → +1
		{Bin: "iptables", Args: []string{"-w", "-F", "AIPLOY-ENV-x"}},                    // maintenance
		{Bin: "iptables", Args: []string{"-w", "-A", "AIPLOY-ENV-x", "-j", "DROP"}},      // maintenance
		{Bin: "iptables", Args: []string{"-w", "-C", "AIPLOY-ENV", "-s", "10.0.0.0/8", "-j", "AIPLOY-ENV-x"},
			Fallback: &Command{Bin: "iptables", Args: []string{"-w", "-I", "AIPLOY-ENV", "1", "-s", "10.0.0.0/8", "-j", "AIPLOY-ENV-x"}}}, // fallback → +1
		{Bin: "ipset", Args: []string{"create", "-exist", "aiploy-egress-x", "hash:net", "timeout", "600"}},    // maintenance
		{Bin: "ipset", Args: []string{"add", "-exist", "aiploy-egress-x", "10.0.0.0/8", "timeout", "600"}},     // maintenance
		{Bin: "iptables", Args: []string{"-w", "-D", "AIPLOY-ENV", "-s", "10.1.0.0/16", "-j", "AIPLOY-ENV-x"}}, // +1
		{Bin: "iptables", Args: []string{"-w", "-X", "AIPLOY-ENV-old"}, IgnoreError: true},                     // +1
		{Bin: "ipset", Args: []string{"destroy", "aiploy-egress-old"}, IgnoreError: true},                      // +1
	}
	applied, err := Apply(context.Background(), f, cmds)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if applied != 5 {
		t.Errorf("applied = %d, want 5 (chain created, jump inserted, jump deleted, chain deleted, set destroyed)", applied)
	}
}

// The -C/-I pair: the check failing is expected (absent jump), the insert
// must run, and a failing insert is an error of the plan.
func TestApplyFallback(t *testing.T) {
	f := &fakeExec{failing: map[string]error{
		"iptables -w -C AIPLOY-ENV -s 10.0.0.0/8 -j AIPLOY-ENV-x": errors.New("iptables: Bad rule"),
	}}
	cmds := []Command{{
		Bin: "iptables", Args: []string{"-w", "-C", "AIPLOY-ENV", "-s", "10.0.0.0/8", "-j", "AIPLOY-ENV-x"},
		Fallback: &Command{Bin: "iptables", Args: []string{"-w", "-I", "AIPLOY-ENV", "1", "-s", "10.0.0.0/8", "-j", "AIPLOY-ENV-x"}},
	}}
	applied, err := Apply(context.Background(), f, cmds)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if applied != 1 {
		t.Errorf("applied = %d, want 1 (the insert)", applied)
	}
	if len(f.calls) != 2 || !strings.HasSuffix(f.calls[1], "iptables -w -I AIPLOY-ENV 1 -s 10.0.0.0/8 -j AIPLOY-ENV-x") {
		t.Errorf("fallback did not run after the failed check: %v", f.calls)
	}

	// A failing insert (also failing fallback) is an error.
	f2 := &fakeExec{failing: map[string]error{
		"iptables -w -C AIPLOY-ENV -s 10.0.0.0/8 -j AIPLOY-ENV-x":   errors.New("iptables: Bad rule"),
		"iptables -w -I AIPLOY-ENV 1 -s 10.0.0.0/8 -j AIPLOY-ENV-x": errors.New("iptables: error"),
	}}
	if _, err := Apply(context.Background(), f2, cmds); err == nil {
		t.Error("a failing fallback must be an error")
	}
}

// An unexpected failure stops the plan and reports what was applied so far.
func TestApplyStopsOnUnexpectedError(t *testing.T) {
	f := &fakeExec{failing: map[string]error{
		"iptables -w -A AIPLOY-ENV-x -j DROP": errors.New("iptables: boom"),
	}}
	cmds := []Command{
		{Bin: "iptables", Args: []string{"-w", "-N", "AIPLOY-ENV-x"}, IgnoreError: true},
		{Bin: "iptables", Args: []string{"-w", "-A", "AIPLOY-ENV-x", "-j", "DROP"}},
		{Bin: "iptables", Args: []string{"-w", "-A", "AIPLOY-ENV-x", "-m", "set", "--match-set", "s", "dst", "-j", "ACCEPT"}},
	}
	applied, err := Apply(context.Background(), f, cmds)
	if err == nil {
		t.Fatal("Apply must fail when a rule cannot be appended")
	}
	if applied != 1 {
		t.Errorf("applied = %d, want 1", applied)
	}
	if len(f.calls) != 2 {
		t.Errorf("the plan continued after the failure: %v", f.calls)
	}
	if !strings.Contains(err.Error(), "-j DROP") {
		t.Errorf("the error does not name the failing command: %v", err)
	}
}
