package main

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"aiploy/internal/client"
)

type ClientConfig struct {
	API    string `json:"api"`
	Token  string `json:"token"`
	CAFile string `json:"ca_file,omitempty"`
	// ClientCert/ClientKey are the mTLS client certificate and key (phase
	// C2). They are always configured together.
	ClientCert string `json:"client_cert,omitempty"`
	ClientKey  string `json:"client_key,omitempty"`
	// EnrollURL is the enrollment endpoint (https://enroll.<domain>).
	EnrollURL string `json:"enroll_url,omitempty"`
	// SelfcheckRepo is the repository of the test project of the
	// self-test (aiploy selfcheck, spec 05 §10). Empty: the deployment
	// part of the self-test is skipped.
	SelfcheckRepo string `json:"selfcheck_repo,omitempty"`
}

// Client wraps the shared client package (internal/client) with the
// file-based configuration of the CLI: config file handling and the CA and
// certificate file paths stay here, while the pinned-root transport, the
// renewal and the enrollment live in the package — the dashboard reuses it
// for attached hosts (phase D).
type Client struct {
	*client.Client
	// cfg is the configuration the client was built from (the paths of the
	// CA and of the client certificate, the repository of the self-test).
	cfg ClientConfig
}

// apiResp is the raw response of the shared client.
type apiResp = client.Resp

// configPath returns the path of the client configuration file (environment
// first, then the default in the home directory).
func configPath() string {
	if p := os.Getenv("AIPLOY_CONFIG"); p != "" {
		return p
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".config", "aiploy", "config.json")
}

// configError is a broken configuration file: the path and the reason. It
// is never swallowed — an operator who edited the file by hand must learn
// that it is broken instead of getting "no API configured".
type configError struct {
	Path string
	Err  error
}

func (e *configError) Error() string {
	return fmt.Sprintf("the configuration file %s is not valid JSON: %v", e.Path, e.Err)
}

// loadConfig reads the environment and the configuration file. It fails when
// no API is configured.
func loadConfig() (ClientConfig, error) {
	cfg, err := loadConfigLenient()
	if err != nil {
		return cfg, err
	}
	if cfg.API == "" {
		return cfg, fmt.Errorf("no API configured (AIPLOY_API or ~/.config/aiploy/config.json)")
	}
	return cfg, nil
}

// loadConfigLenient reads the configuration without requiring an API: the
// enrollment works before any platform access is configured.
//
// A configuration file that cannot be parsed is an error (with its path
// and the reason) — it is never ignored, and it never looks like a missing
// configuration.
func loadConfigLenient() (ClientConfig, error) {
	var cfg ClientConfig
	cfg.API = os.Getenv("AIPLOY_API")
	cfg.Token = os.Getenv("AIPLOY_TOKEN")
	cfg.CAFile = os.Getenv("AIPLOY_CA")
	cfg.ClientCert = os.Getenv("AIPLOY_CLIENT_CERT")
	cfg.ClientKey = os.Getenv("AIPLOY_CLIENT_KEY")
	cfg.EnrollURL = os.Getenv("AIPLOY_ENROLL_URL")
	cfg.SelfcheckRepo = os.Getenv("AIPLOY_SELFCHECK_REPO")
	path := configPath()
	if data, err := os.ReadFile(path); err == nil {
		var fileCfg ClientConfig
		if err := json.Unmarshal(data, &fileCfg); err != nil {
			return cfg, &configError{Path: path, Err: err}
		}
		if cfg.API == "" {
			cfg.API = fileCfg.API
		}
		if cfg.Token == "" {
			cfg.Token = fileCfg.Token
		}
		if cfg.CAFile == "" {
			cfg.CAFile = fileCfg.CAFile
		}
		if cfg.ClientCert == "" {
			cfg.ClientCert = fileCfg.ClientCert
		}
		if cfg.ClientKey == "" {
			cfg.ClientKey = fileCfg.ClientKey
		}
		if cfg.EnrollURL == "" {
			cfg.EnrollURL = fileCfg.EnrollURL
		}
		if cfg.SelfcheckRepo == "" {
			cfg.SelfcheckRepo = fileCfg.SelfcheckRepo
		}
	}
	return cfg, nil
}

// newClient builds the CLI client: the pinned root comes from the CA file
// (system roots when none is configured), the client key pair from its
// files. A configured pair that cannot be loaded is an explicit error —
// never a silent fallback to token-only.
func newClient(cfg ClientConfig) (*Client, error) {
	if (cfg.ClientCert == "") != (cfg.ClientKey == "") {
		return nil, fmt.Errorf("client_cert and client_key must be configured together")
	}
	var rootPEM []byte
	if cfg.CAFile != "" {
		var err error
		rootPEM, err = os.ReadFile(cfg.CAFile)
		if err != nil {
			return nil, err
		}
	}
	cc := client.Config{API: cfg.API, Token: cfg.Token, RootPEM: rootPEM}
	if cfg.ClientCert != "" {
		cc.CertFile, cc.KeyFile = cfg.ClientCert, cfg.ClientKey
		// A pair that does not load any more (a crash between the two
		// renames of the renewal) is repaired from the backup of the last
		// valid pair — the operator must learn about it.
		cc.RepairHook = func(certFile, keyFile string) {
			fmt.Fprintf(os.Stderr, "warn: das Client-Zertifikat und der Schlüssel passten nicht mehr zusammen — die letzte gültige Paarung wurde wiederhergestellt (%s, %s); das Zertifikat wird beim nächsten Lauf erneuert.\n", certFile, keyFile)
		}
	}
	inner, err := client.New(cc)
	if err != nil {
		return nil, err
	}
	return &Client{Client: inner, cfg: cfg}, nil
}

// do performs a request after the opportunistic certificate renewal.
func (c *Client) do(method, path string, body any) (apiResp, error) {
	return c.Client.Do(method, path, body)
}

// doQuery performs a request with an escaped query (url.Values) after the
// opportunistic certificate renewal.
func (c *Client) doQuery(method, path string, query url.Values, body any) (apiResp, error) {
	return c.Client.DoQuery(method, path, query, body)
}

// doRaw performs a request without the renewal check (the renewal itself
// must not recurse into it).
func (c *Client) doRaw(method, path string, body any) (apiResp, error) {
	return c.Client.DoRaw(method, path, body)
}

// call performs a request and returns a readable message on errors.
func (c *Client) call(method, path string, body any) (map[string]any, int, error) {
	return c.callQuery(method, path, nil, body)
}

// callQuery performs a request with an escaped query and returns a
// readable message on errors. The query values are encoded by the client —
// a service name with a space, an ampersand or a hash cannot break the
// request.
func (c *Client) callQuery(method, path string, query url.Values, body any) (map[string]any, int, error) {
	r, err := c.doQuery(method, path, query, body)
	if err != nil {
		return nil, 0, err
	}
	var m map[string]any
	_ = json.Unmarshal(r.Body, &m)
	if r.Status >= 400 {
		if m != nil {
			if e, ok := m["error"].(map[string]any); ok {
				return m, r.Status, fmt.Errorf("%s: %v (%v)", e["code"], e["message"], e["hint"])
			}
		}
		return m, r.Status, fmt.Errorf("HTTP %d: %s", r.Status, string(r.Body))
	}
	return m, r.Status, nil
}

func printJSON(v any) {
	data, _ := json.MarshalIndent(v, "", "  ")
	fmt.Println(string(data))
}

func main() {
	// `ca` (offline root CA tooling) and `mtls` (client certificate
	// enrollment) work on local files and are dispatched before any HTTP
	// client is built. They exit with 1 on failure, 2 on usage errors.
	if len(os.Args) > 1 && os.Args[1] == "ca" {
		os.Exit(runCA(os.Args[2:]))
	}
	if len(os.Args) > 1 && os.Args[1] == "mtls" {
		os.Exit(runMTLS(os.Args[2:]))
	}
	if len(os.Args) > 1 && os.Args[1] == "mcp" {
		os.Exit(runMCP())
	}
	cfg, err := loadConfig()
	if err != nil {
		fmt.Fprintln(os.Stderr, "fehler:", err)
		os.Exit(2)
	}
	client, err := newClient(cfg)
	if err != nil {
		fmt.Fprintln(os.Stderr, "fehler:", err)
		os.Exit(2)
	}
	args := os.Args[1:]
	if len(args) == 0 {
		usage()
		os.Exit(2)
	}
	if err := runCLI(client, args); err != nil {
		fmt.Fprintln(os.Stderr, "fehler:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Println(`Usage:
  aiploy ping
  aiploy whoami
  aiploy doctor
  aiploy project create <name> <repo-url> [branch]
  aiploy project list
  aiploy project verify <name>
  aiploy env create <projekt> <dev|preview|beta> [branch]
  aiploy env status <projekt> <env>
  aiploy env deploy <projekt> <env> [ref]
  aiploy env logs <projekt> <env> [service] [--build]
  aiploy env rollback <projekt> <env> [previous|sha]
  aiploy env destroy <projekt> <env>
  aiploy secret set <projekt> <env> KEY=VALUE [KEY=VALUE...]
  aiploy secret list <projekt> <env>
  aiploy deployment status <id>
  aiploy deployment cancel <id>
  aiploy token list
  aiploy token create <name> [--role agent|operator] [--scope-project <projekt>]
  aiploy token revoke <id>
  aiploy selfcheck [--project <name>] [--repo <url>] [--env <env>] [--keep]
  aiploy ca init-root --out DIR [--cn ...] [--days 3650] [--force]
  aiploy ca issue-intermediate --root-cert F --root-key F --out DIR [--cn ...] [--days 1825] [--force]
  aiploy ca verify --root-cert F --intermediate-cert F --intermediate-key F
  aiploy ca fingerprint --cert F
  aiploy mtls enroll --enroll-token-file F [--label L] [--enroll-url URL]
  aiploy mtls enroll-token --token-id tok_x [--label L] [--ttl-minutes N]
  aiploy mtls list
  aiploy mtls revoke <serial>
  aiploy mcp            MCP server (stdio) for OpenCode`)
}

func runCLI(c *Client, args []string) error {
	switch args[0] {
	case "ping":
		m, _, err := c.call("GET", "/v1/ping", nil)
		if err == nil {
			printJSON(m)
		}
		return err
	case "whoami":
		m, _, err := c.call("GET", "/v1/whoami", nil)
		if err == nil {
			printJSON(m)
		}
		return err
	case "doctor":
		m, _, err := c.call("GET", "/v1/health", nil)
		if err == nil {
			printJSON(m)
		}
		return err
	case "project":
		return projectCLI(c, args[1:])
	case "env":
		return envCLI(c, args[1:])
	case "secret":
		return secretCLI(c, args[1:])
	case "token":
		return tokenCLI(c, args[1:])
	case "selfcheck":
		return selfcheckCLI(c, args[1:])
	case "deployment":
		if len(args) >= 3 && args[1] == "status" {
			m, _, err := c.call("GET", "/v1/deployments/"+args[2], nil)
			if err == nil {
				printJSON(m)
			}
			return err
		}
		if len(args) >= 3 && args[1] == "cancel" {
			m, _, err := c.call("POST", "/v1/deployments/"+args[2]+"/cancel", map[string]any{})
			if err == nil {
				printJSON(m)
			}
			return err
		}
	}
	usage()
	return fmt.Errorf("unknown command")
}

func projectCLI(c *Client, args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("project <create|list|verify>")
	}
	switch args[0] {
	case "create":
		if len(args) < 3 {
			return fmt.Errorf("project create <name> <repo-url> [branch]")
		}
		body := map[string]any{"name": args[1], "repo_url": args[2]}
		if len(args) > 3 {
			body["default_branch"] = args[3]
		}
		m, _, err := c.call("POST", "/v1/projects", body)
		if err == nil {
			printJSON(m)
		}
		return err
	case "list":
		m, _, err := c.call("GET", "/v1/projects", nil)
		if err == nil {
			printJSON(m)
		}
		return err
	case "verify":
		if len(args) < 2 {
			return fmt.Errorf("project verify <name>")
		}
		m, _, err := c.call("POST", "/v1/projects/"+args[1]+"/verify", map[string]any{})
		if err == nil {
			printJSON(m)
		}
		return err
	}
	return fmt.Errorf("unknown project command")
}

func envCLI(c *Client, args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("env <create|status|deploy|logs|rollback|destroy>")
	}
	switch args[0] {
	case "create":
		if len(args) < 3 {
			return fmt.Errorf("env create <projekt> <env> [branch]")
		}
		body := map[string]any{}
		if len(args) > 3 {
			// A branch environment has its own URL: POST .../environments/dev
			// with {"branch": "feature/x"}.
			body["branch"] = args[3]
		}
		m, _, err := c.call("POST", "/v1/projects/"+args[1]+"/environments/"+args[2], body)
		if err == nil {
			printJSON(m)
		}
		return err
	case "status":
		if len(args) < 3 {
			return fmt.Errorf("env status <projekt> <env>")
		}
		m, _, err := c.call("GET", "/v1/projects/"+args[1]+"/environments/"+args[2], nil)
		if err == nil {
			printJSON(m)
		}
		return err
	case "deploy":
		if len(args) < 3 {
			return fmt.Errorf("env deploy <projekt> <env> [ref]")
		}
		body := map[string]any{}
		if len(args) > 3 {
			body["ref"] = args[3]
		}
		m, _, err := c.call("POST", "/v1/projects/"+args[1]+"/environments/"+args[2]+"/deployments", body)
		if err == nil {
			printJSON(m)
		}
		return err
	case "logs":
		if len(args) < 3 {
			return fmt.Errorf("env logs <projekt> <env> [service] [--build]")
		}
		// Determine deployment ID via environment status
		m, _, err := c.call("GET", "/v1/projects/"+args[1]+"/environments/"+args[2], nil)
		if err != nil {
			return err
		}
		depID, _ := nestedString(m, "environment", "current", "deployment_id")
		if depID == "" {
			return fmt.Errorf("no current deployment")
		}
		stream := "run"
		service := ""
		for _, a := range args[3:] {
			if a == "--build" {
				stream = "build"
			} else {
				service = a
			}
		}
		// The query is built with url.Values: a service name with a space
		// or an ampersand must not break the request (and must not inject
		// a parameter).
		q := url.Values{"stream": {stream}, "tail": {"300"}}
		if service != "" {
			q.Set("service", service)
		}
		m, _, err = c.callQuery("GET", "/v1/deployments/"+depID+"/logs", q, nil)
		if err != nil {
			return err
		}
		if logs, ok := m["logs"].(string); ok {
			fmt.Println(logs)
		} else {
			printJSON(m)
		}
		return nil
	case "rollback":
		if len(args) < 3 {
			return fmt.Errorf("env rollback <projekt> <env> [previous|sha]")
		}
		body := map[string]any{}
		if len(args) > 3 {
			body["to"] = args[3]
		}
		m, _, err := c.call("POST", "/v1/projects/"+args[1]+"/environments/"+args[2]+"/rollback", body)
		if err == nil {
			printJSON(m)
		}
		return err
	case "destroy":
		if len(args) < 3 {
			return fmt.Errorf("env destroy <projekt> <env>")
		}
		m, _, err := c.call("DELETE", "/v1/projects/"+args[1]+"/environments/"+args[2], nil)
		if err == nil {
			printJSON(m)
		}
		return err
	}
	return fmt.Errorf("unknown env command")
}

func secretCLI(c *Client, args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("secret <set|list>")
	}
	switch args[0] {
	case "set":
		if len(args) < 4 {
			return fmt.Errorf("secret set <projekt> <env> KEY=VALUE [...]")
		}
		secrets := map[string]any{}
		for _, kv := range args[3:] {
			k, v, ok := strings.Cut(kv, "=")
			if !ok {
				return fmt.Errorf("expected KEY=VALUE, got %q", kv)
			}
			secrets[k] = v
		}
		m, _, err := c.call("PUT", "/v1/projects/"+args[1]+"/environments/"+args[2]+"/secrets", map[string]any{"secrets": secrets})
		if err == nil {
			printJSON(m)
		}
		return err
	case "list":
		if len(args) < 3 {
			return fmt.Errorf("secret list <projekt> <env>")
		}
		m, _, err := c.call("GET", "/v1/projects/"+args[1]+"/environments/"+args[2]+"/secrets", nil)
		if err == nil {
			printJSON(m)
		}
		return err
	}
	return fmt.Errorf("unknown secret command")
}

func nestedString(m map[string]any, keys ...string) (string, bool) {
	cur := any(m)
	for _, k := range keys {
		mp, ok := cur.(map[string]any)
		if !ok {
			return "", false
		}
		cur = mp[k]
	}
	s, ok := cur.(string)
	return s, ok
}
