// Package policy validates resolved compose configurations against the
// deployment policy in docs/spec/04-deployments.md. It is a pure Go port of
// the reference validator from spike S2 (spikes/s2-policy), rule for rule:
// identical rule ids, service names, violation order and value semantics.
// Parity is verified against the corpus with test/policy-parity.sh.
package policy

import (
	"fmt"
	"os"
)

// Violation is a single policy violation. Rule ids are stable and referenced
// by the test corpus (test/compose-corpus/manifest.json).
type Violation struct {
	Service string `json:"service"`
	Rule    string `json:"rule"`
	Value   any    `json:"value"`
}

// Validate checks the resolved compose JSON at resolvedJSON (the output of
// `compose config --format json`) plus the agent's raw compose file
// rawCompose for keys that the resolver drops during resolution
// (env_file, mem_swappiness). rawCompose may be empty. repoRoot is the
// repository directory for path checks; an empty string means every path
// must be relative. Any read or parse error is returned, so callers fail
// closed.
func Validate(resolvedJSON, rawCompose, repoRoot string) ([]Violation, error) {
	data, err := os.ReadFile(resolvedJSON)
	if err != nil {
		return nil, err
	}
	var raws []string
	if rawCompose != "" {
		raws = append(raws, rawCompose)
	}
	return ValidateJSON(data, raws, repoRoot)
}

// ValidateJSON is Validate for an in-memory resolved configuration and any
// number of raw compose files.
func ValidateJSON(data []byte, rawComposes []string, repoRoot string) ([]Violation, error) {
	cfg, err := decodeJSONOrdered(data)
	if err != nil {
		return nil, fmt.Errorf("invalid resolved configuration: %w", err)
	}
	violations := validateConfig(cfg, repoRoot)
	for _, raw := range rawComposes {
		if err := scanRawFile(raw, repoRoot, &violations, map[string]struct{}{}, 0); err != nil {
			return nil, err
		}
	}
	return violations, nil
}
