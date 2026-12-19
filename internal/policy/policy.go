// Package policy führt den in Spike S2 getesteten Python-Validator aus.
// Das Skript ist per go:embed eingebettet; aiployd schreibt es bei Bedarf in ein
// temporäres Verzeichnis und ruft python3 damit auf. Die Portierung nach Go ist
// für Phase 3 vorgesehen (siehe docs/plan/phase1-fortschritt.md).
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

// Validate prüft ein aufgelöstes Compose-JSON plus die Rohdatei des Agenten
// (für env_file/mem_swappiness, die Compose v5 in der Auflösung verwirft).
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
