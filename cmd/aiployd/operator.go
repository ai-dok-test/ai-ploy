package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"aiploy/internal/config"
	"aiploy/internal/dashboard"
	"aiploy/internal/store"
)

// `aiployd operator …` (phase D, spec 07 §9): setup codes, the
// non-interactive account and the session revoke, runnable while the
// daemon is up (short transactions under WAL). Config and store load like
// runBackupState; usage errors exit 2, failures exit 1. No command ever
// prints or logs the password, the setup code twice, a hash or a token.
func runOperator(args []string) {
	if len(args) == 0 {
		operatorUsage()
		os.Exit(2)
	}
	sub, rest := args[0], args[1:]
	var opts operatorOpts
	var err error
	switch sub {
	case "setup-code":
		opts, err = parseOperatorArgs(rest, operatorFlags{ttl: true})
	case "set":
		opts, err = parseOperatorArgs(rest, operatorFlags{user: true, passwordFile: true})
	case "revoke-sessions":
		opts, err = parseOperatorArgs(rest, operatorFlags{})
	default:
		operatorUsage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "aiployd operator "+sub+": "+err.Error())
		operatorUsage()
		os.Exit(2)
	}
	if sub == "set" && (opts.user == "" || opts.passwordFile == "") {
		fmt.Fprintln(os.Stderr, "aiployd operator set: --user and --password-file are required")
		os.Exit(2)
	}
	cfg, err := loadOperatorConfig(opts.configPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "config: "+err.Error())
		os.Exit(1)
	}
	st, err := store.Open(cfg.DBPath(), cfg.MasterKeyPath())
	if err != nil {
		fmt.Fprintln(os.Stderr, "open store: "+err.Error())
		os.Exit(1)
	}
	defer st.Close()
	accounts := dashboard.New(st)

	switch sub {
	case "setup-code":
		code, expires, err := accounts.MintSetupCode(opts.ttl)
		if err != nil {
			fmt.Fprintln(os.Stderr, "mint setup code: "+err.Error())
			os.Exit(1)
		}
		// Shown once; the store keeps only the SHA-256.
		fmt.Println(code)
		fmt.Println("expires " + expires.UTC().Format(time.RFC3339))
	case "set":
		if err := operatorSet(accounts, opts); err != nil {
			fmt.Fprintln(os.Stderr, "operator set: "+err.Error())
			// A password file that is not 0600 or stricter is a usage
			// error (exit 2); everything else is a failure (exit 1).
			if errors.Is(err, errPasswordFileMode) {
				os.Exit(2)
			}
			os.Exit(1)
		}
		fmt.Println("dashboard account set, all sessions revoked")
	case "revoke-sessions":
		if err := accounts.RevokeAll(); err != nil {
			fmt.Fprintln(os.Stderr, "revoke sessions: "+err.Error())
			os.Exit(1)
		}
		fmt.Println("all dashboard sessions revoked")
	}
}

// operatorSet reads the password file and sets the account. The file must
// have mode 0600 or stricter (a usage error, exit 2); its first line
// without the trailing newline is the password, which appears in no
// argument and no output.
func operatorSet(accounts *dashboard.Accounts, opts operatorOpts) error {
	info, err := os.Stat(opts.passwordFile)
	if err != nil {
		return fmt.Errorf("password file: %w", err)
	}
	if !info.Mode().IsRegular() {
		return errors.New("password file must be a regular file")
	}
	if !passwordFilePermOK(info.Mode().Perm()) {
		return errPasswordFileMode
	}
	data, err := os.ReadFile(opts.passwordFile)
	if err != nil {
		return fmt.Errorf("password file: %w", err)
	}
	return accounts.Set(opts.user, passwordFromFile(data))
}

// errPasswordFileMode is reported without the file contents.
var errPasswordFileMode = errors.New("password file must have mode 0600 or stricter")

func operatorUsage() {
	fmt.Fprintln(os.Stderr, `Usage:
  aiployd operator setup-code [--ttl 24h] [--config PATH]
  aiployd operator set --user NAME --password-file FILE [--config PATH]
  aiployd operator revoke-sessions [--config PATH]`)
}

// operatorOpts holds the parsed flags of one operator sub-command.
type operatorOpts struct {
	configPath   string
	ttl          time.Duration
	user         string
	passwordFile string
}

// operatorFlags selects the flags a sub-command accepts: an unknown or
// disallowed flag is a usage error.
type operatorFlags struct {
	ttl, user, passwordFile bool
}

// parseOperatorArgs parses the flags of an operator sub-command. Unknown
// arguments, missing values and disallowed flags are errors (exit 2); the
// defaults are the config path of the daemon and the setup-code TTL of
// spec 07.
func parseOperatorArgs(args []string, allowed operatorFlags) (operatorOpts, error) {
	opts := operatorOpts{configPath: "/etc/aiploy/config.yaml", ttl: dashboard.DefaultSetupCodeTTL}
	for i := 0; i < len(args); i++ {
		needValue := func(flag string) (string, error) {
			if i+1 >= len(args) {
				return "", fmt.Errorf("%s needs a value", flag)
			}
			i++
			return args[i], nil
		}
		switch args[i] {
		case "--config":
			v, err := needValue("--config")
			if err != nil {
				return operatorOpts{}, err
			}
			opts.configPath = v
		case "--ttl":
			if !allowed.ttl {
				return operatorOpts{}, fmt.Errorf("unknown flag --ttl")
			}
			v, err := needValue("--ttl")
			if err != nil {
				return operatorOpts{}, err
			}
			d, err := parseOperatorTTL(v)
			if err != nil {
				return operatorOpts{}, err
			}
			opts.ttl = d
		case "--user":
			if !allowed.user {
				return operatorOpts{}, fmt.Errorf("unknown flag --user")
			}
			v, err := needValue("--user")
			if err != nil {
				return operatorOpts{}, err
			}
			if v == "" {
				return operatorOpts{}, errors.New("--user must not be empty")
			}
			opts.user = v
		case "--password-file":
			if !allowed.passwordFile {
				return operatorOpts{}, fmt.Errorf("unknown flag --password-file")
			}
			v, err := needValue("--password-file")
			if err != nil {
				return operatorOpts{}, err
			}
			opts.passwordFile = v
		default:
			// The argument itself is never echoed: a mistyped
			// "--password-file=<secret>" would end up in the installer
			// log. Only its position is reported.
			return operatorOpts{}, fmt.Errorf("unknown argument at position %d", i+1)
		}
	}
	return opts, nil
}

// parseOperatorTTL parses the --ttl value (a Go duration such as 24h); it
// must be positive. The value is never echoed: an argument value can be a
// secret, and the messages of the CLI end up in the installer log.
func parseOperatorTTL(v string) (time.Duration, error) {
	d, err := time.ParseDuration(v)
	if err != nil {
		return 0, errors.New("invalid --ttl value (a duration such as 24h)")
	}
	if d <= 0 {
		return 0, errors.New("invalid --ttl value (must be positive)")
	}
	return d, nil
}

// passwordFilePermOK reports whether the mode is 0600 or stricter: group
// and others must have no permission at all.
func passwordFilePermOK(mode os.FileMode) bool {
	return mode&0o077 == 0
}

// passwordFromFile extracts the password: the first line of the file
// without its trailing newline (a CR from a CRLF file is dropped too).
func passwordFromFile(data []byte) string {
	line, _, _ := bytes.Cut(data, []byte("\n"))
	return strings.TrimSuffix(string(line), "\r")
}

// loadOperatorConfig loads the configuration like runBackupState: a
// missing file falls back to the defaults plus AIPLOY_DOMAIN and
// AIPLOY_STATE_DIR, an existing but broken file is an error.
func loadOperatorConfig(path string) (config.Config, error) {
	cfg, err := config.Load(path)
	if err == nil {
		return cfg, nil
	}
	if _, serr := os.Stat(path); serr == nil {
		return config.Config{}, err
	}
	cfg = config.Defaults()
	if d := os.Getenv("AIPLOY_DOMAIN"); d != "" {
		cfg.Domain = d
	}
	if d := os.Getenv("AIPLOY_STATE_DIR"); d != "" {
		cfg.StateDir = d
	}
	return cfg, nil
}
