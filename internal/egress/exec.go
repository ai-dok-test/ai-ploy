package egress

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
)

// Runner executes one planned command. The deploy package adapts its own
// injectable command runner to this interface, so reconciliation tests run
// hermetically (no iptables, no ipset, no Docker).
type Runner interface {
	Run(ctx context.Context, bin string, args []string) (string, error)
}

// RunnerFunc adapts a function to Runner.
type RunnerFunc func(ctx context.Context, bin string, args []string) (string, error)

// Run calls f.
func (f RunnerFunc) Run(ctx context.Context, bin string, args []string) (string, error) {
	return f(ctx, bin, args)
}

// SystemRunner shells out to iptables/ipset and returns the combined output.
func SystemRunner() Runner {
	return RunnerFunc(func(ctx context.Context, bin string, args []string) (string, error) {
		cmd := exec.CommandContext(ctx, bin, args...)
		var buf bytes.Buffer
		cmd.Stdout, cmd.Stderr = &buf, &buf
		err := cmd.Run()
		return buf.String(), err
	})
}

// Apply executes the planned commands in order and reports how many of them
// changed persistent state. State changes are: a fresh -N (the chain was
// created — an existing chain makes -N fail and is tolerated), an inserted
// or deleted jump, a deleted chain and a destroyed set. The maintenance
// operations (-C checks, create/add with -exist, flush, rule re-adds) do not
// count — otherwise every reconciliation cycle would report every
// allowlisted environment as changed.
func Apply(ctx context.Context, r Runner, cmds []Command) (int, error) {
	applied := 0
	for _, c := range cmds {
		_, err := r.Run(ctx, c.Bin, c.Args)
		if err == nil {
			if countsAsChange(c) {
				applied++
			}
			continue
		}
		if c.Fallback != nil {
			if _, ferr := r.Run(ctx, c.Fallback.Bin, c.Fallback.Args); ferr != nil {
				return applied, fmt.Errorf("%s: %v; fallback failed: %s: %w", c, err, c.Fallback, ferr)
			}
			applied++ // the fallback is always a state change (-I)
			continue
		}
		if c.IgnoreError {
			continue
		}
		return applied, fmt.Errorf("%s: %w", c, err)
	}
	return applied, nil
}

// countsAsChange reports whether a successful command changed persistent
// state (see Apply). The iptables op sits behind the "-w" option.
func countsAsChange(c Command) bool {
	for _, a := range c.Args {
		switch a {
		case "-w":
			continue
		case "-N", "-I", "-D", "-X", "destroy":
			// A successful -N created the chain (an existing one makes it
			// fail and is tolerated by IgnoreError); create/add run with
			// -exist and are maintenance.
			return true
		default:
			return false
		}
	}
	return false
}
