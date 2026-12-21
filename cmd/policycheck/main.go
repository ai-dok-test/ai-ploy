// Command policycheck validates a resolved compose configuration against the
// deployment policy (docs/spec/04-deployments.md).
//
// Usage:
//
//	policycheck [--repo-root DIR] [--raw-compose FILE]... [FILE.json | -]
//
// The input is the resolved configuration (output of
// `compose config --format json`); "-" reads it from stdin. Raw compose files
// given with --raw-compose are scanned in addition for keys the resolver
// drops (env_file, mem_swappiness). --repo-root enables absolute path checks
// against the repository; without it every path must be relative.
//
// Output: {"violations": [{"service": ..., "rule": ..., "value": ...}, ...]}
// Exit codes: 0 = no violations, 1 = violations, 2 = read/JSON error.
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"aiploy/internal/policy"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	var repoRoot string
	var repoRootSet bool
	var rawComposes []string
	var positional []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--repo-root":
			if i+1 >= len(args) {
				return usage(stderr, "--repo-root needs a directory argument")
			}
			i++
			repoRoot = args[i]
			repoRootSet = true
		case strings.HasPrefix(arg, "--repo-root="):
			repoRoot = strings.TrimPrefix(arg, "--repo-root=")
			repoRootSet = true
		case arg == "--raw-compose":
			if i+1 >= len(args) {
				return usage(stderr, "--raw-compose needs a file argument")
			}
			i++
			rawComposes = append(rawComposes, args[i])
		case strings.HasPrefix(arg, "--raw-compose="):
			rawComposes = append(rawComposes, strings.TrimPrefix(arg, "--raw-compose="))
		case arg != "-" && strings.HasPrefix(arg, "-"):
			return usage(stderr, "unknown option: "+arg)
		default:
			positional = append(positional, arg)
		}
	}
	if len(positional) > 1 {
		return usage(stderr, "only one input file is allowed")
	}
	// An explicitly empty repo root behaves like the current directory (the
	// reference resolves an empty root against the working directory); the
	// library API uses the empty string for "paths must be relative".
	if repoRootSet && repoRoot == "" {
		repoRoot = "."
	}
	path := "-"
	if len(positional) == 1 {
		path = positional[0]
	}

	var data []byte
	var err error
	if path == "-" {
		data, err = io.ReadAll(stdin)
	} else {
		data, err = os.ReadFile(path)
	}
	if err != nil {
		return errorExit(stdout, err)
	}
	violations, err := policy.ValidateJSON(data, rawComposes, repoRoot)
	if err != nil {
		return errorExit(stdout, err)
	}

	encoder := json.NewEncoder(stdout)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(struct {
		Violations []policy.Violation `json:"violations"`
	}{Violations: violations}); err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	if len(violations) > 0 {
		return 1
	}
	return 0
}

func usage(stderr io.Writer, message string) int {
	fmt.Fprintf(stderr, "usage: policycheck [--repo-root DIR] [--raw-compose FILE]... [FILE.json|-]\n%s\n", message)
	return 2
}

func errorExit(stdout io.Writer, err error) int {
	encoder := json.NewEncoder(stdout)
	encoder.SetEscapeHTML(false)
	_ = encoder.Encode(struct {
		Error string `json:"error"`
	}{Error: err.Error()})
	return 2
}
