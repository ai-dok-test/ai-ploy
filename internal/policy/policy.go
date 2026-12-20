// Package policy runs the Python validator tested in spike S2.
// The script is embedded via go:embed; aiployd writes it to a temporary
// directory when needed and runs python3 with it. Porting to Go is
// for phase 3 (see docs/plan/phase1-fortschritt.md).
package policy

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
)

//go:embed policycheck.py
var script []byte

type Violation struct {
	Service string `json:"service"`
	Rule    string `json:"rule"`
	Value   any    `json:"value"`
}

// Validate checks a resolved compose JSON plus the agent's raw file
// (for env_file/mem_swappiness, which Compose v5 drops during resolution).
func Validate(resolvedJSON, rawCompose, repoRoot string) ([]Violation, error) {
	dir, err := os.MkdirTemp("", "aiploy-policy-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	scriptPath := filepath.Join(dir, "policycheck.py")
	if err := os.WriteFile(scriptPath, script, 0o600); err != nil {
		return nil, err
	}
	args := []string{scriptPath, "--repo-root", repoRoot}
	if rawCompose != "" {
		args = append(args, "--raw-compose", rawCompose)
	}
	args = append(args, resolvedJSON)
	cmd := exec.CommandContext(context.Background(), "python3", args...)
	out, err := cmd.Output()
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok && ee.ExitCode() == 1 {
			var res struct {
				Violations []Violation `json:"violations"`
			}
			if jerr := json.Unmarshal(out, &res); jerr == nil {
				return res.Violations, nil
			}
		}
		return nil, fmt.Errorf("policycheck fehlgeschlagen: %v (%s)", err, string(out))
	}
	var res struct {
		Violations []Violation `json:"violations"`
	}
	if err := json.Unmarshal(out, &res); err != nil {
		return nil, err
	}
	return res.Violations, nil
}
