package main

// The token administration of the platform (operator only): the API
// endpoints are POST /v1/tokens, GET /v1/tokens and DELETE /v1/tokens/{id}
// (spec 02 §"Platform"). What the endpoints cannot do is said in the
// output instead of failing silently: the secret of a token is shown only
// once (at the creation) and a token cannot be renamed or rotated — the
// API has no endpoint for it.

import (
	"errors"
	"flag"
	"fmt"
	"net/url"
	"os"
	"strings"
)

// tokenCLI dispatches `aiploy token ...`.
func tokenCLI(c *Client, args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("token <list|create|revoke>")
	}
	switch args[0] {
	case "list":
		return tokenList(c)
	case "create":
		return tokenCreate(c, args[1:])
	case "revoke":
		return tokenRevoke(c, args[1:])
	case "-h", "--help", "help":
		tokenUsage()
		return nil
	}
	return fmt.Errorf("unknown token command")
}

// tokenUsage prints the usage of the token command.
func tokenUsage() {
	fmt.Fprintln(os.Stderr, `Usage:
  aiploy token list
  aiploy token create <name> [--role agent|operator] [--scope-project <projekt>]
  aiploy token revoke <id>`)
}

// tokenList lists the API tokens (operator only). The secrets are never
// part of the answer — the platform stores only their hash.
func tokenList(c *Client) error {
	m, _, err := c.call("GET", "/v1/tokens", nil)
	if err != nil {
		return err
	}
	printJSON(m)
	fmt.Fprintln(os.Stderr, "hinweis: die Secrets der Tokens werden nie ausgegeben — sie sind nur bei der Erstellung sichtbar.")
	return nil
}

// tokenCreate mints a new API token (operator only). The secret is part of
// the answer and is shown only once.
func tokenCreate(c *Client, args []string) error {
	fs := flag.NewFlagSet("token create", flag.ContinueOnError)
	role := fs.String("role", "agent", "role of the token (agent|operator)")
	scope := fs.String("scope-project", "", "project the token is limited to (empty: all projects)")
	// The name of the token may stand before the options — the flag
	// package stops at the first positional argument.
	flagArgs, positional := splitFlags(fs, args)
	if err := fs.Parse(flagArgs); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if len(positional) < 1 {
		return fmt.Errorf("token create <name> [--role agent|operator] [--scope-project <projekt>]")
	}
	if *role != "agent" && *role != "operator" {
		return fmt.Errorf("unknown role %q (agent|operator)", *role)
	}
	body := map[string]any{"name": positional[0], "role": *role}
	if *scope != "" {
		body["scope_project"] = *scope
	}
	m, _, err := c.call("POST", "/v1/tokens", body)
	if err != nil {
		return err
	}
	printJSON(m)
	fmt.Fprintln(os.Stderr, "hinweis: der Token wird nur einmal angezeigt — jetzt kopieren und sicher ablegen.")
	return nil
}

// splitFlags separates the options from the positional arguments: the flag
// package stops parsing at the first positional argument, but the name of
// the token may stand before the options.
func splitFlags(fs *flag.FlagSet, args []string) (flagArgs, positional []string) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			positional = append(positional, args[i+1:]...)
			break
		}
		if !strings.HasPrefix(a, "-") || a == "-" {
			positional = append(positional, a)
			continue
		}
		flagArgs = append(flagArgs, a)
		name := strings.TrimLeft(a, "-")
		if strings.Contains(name, "=") || i+1 >= len(args) {
			continue
		}
		next := args[i+1]
		if strings.HasPrefix(next, "-") {
			continue
		}
		f := fs.Lookup(name)
		if f != nil {
			if bf, ok := f.Value.(interface{ IsBoolFlag() bool }); ok && bf.IsBoolFlag() {
				continue
			}
		}
		// The option takes the next argument as its value.
		flagArgs = append(flagArgs, next)
		i++
	}
	return flagArgs, positional
}

// tokenRevoke revokes an API token by its id (operator only).
func tokenRevoke(c *Client, args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("token revoke <id>")
	}
	m, _, err := c.call("DELETE", "/v1/tokens/"+url.PathEscape(args[0]), nil)
	if err != nil {
		return err
	}
	printJSON(m)
	return nil
}
