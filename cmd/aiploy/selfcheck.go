package main

// The self-test of the installation (spec 05 §10): the platform is checked
// end to end — the API answers, the token is accepted, the platform is
// healthy, the HTTPS URL of the API verifies against the configured CA and
// the test project is deployed, checked against the CA and destroyed again.
//
// The name of the test project of the spec ("aiploy-selfcheck") is a
// reserved name on the platform (the API answers 409 reserved_name), so the
// probe uses "aiploy-selfcheck-probe". The repository of the test project
// is not built into the platform: it is configured (--repo,
// AIPLOY_SELFCHECK_REPO or selfcheck_repo in the configuration file).
// Without it the deployment part of the self-test cannot run — the command
// says so, and --require-deploy turns it into an error.

import (
	"errors"
	"flag"
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"

	"aiploy/internal/client"
)

const (
	// selfcheckProject is the name of the test project of the self-test.
	selfcheckProject = "aiploy-selfcheck-probe"
	// selfcheckEnv is the environment of the test project.
	selfcheckEnv = "dev"
)

// selfcheckStep is one step of the self-test.
type selfcheckStep struct {
	name string
	ok   bool
	skip bool
	note string
	err  error
}

// String renders the step for the output.
func (s selfcheckStep) String() string {
	switch {
	case s.skip:
		return fmt.Sprintf("  [übersprungen] %s%s", s.name, selfcheckNote(s.note))
	case s.ok:
		return fmt.Sprintf("  [ok]          %s%s", s.name, selfcheckNote(s.note))
	default:
		note := s.note
		if s.err != nil {
			if note != "" {
				note += " — "
			}
			note += s.err.Error()
		}
		return fmt.Sprintf("  [fehler]      %s%s", s.name, selfcheckNote(note))
	}
}

// selfcheckNote formats the note of a step.
func selfcheckNote(note string) string {
	if note == "" {
		return ""
	}
	return " — " + note
}

// selfcheckCLI dispatches `aiploy selfcheck ...`. It returns an error when a
// step failed (the exit code of the command is then 1).
func selfcheckCLI(c *Client, args []string) error {
	fs := flag.NewFlagSet("selfcheck", flag.ContinueOnError)
	project := fs.String("project", selfcheckProject, "name of the test project")
	repo := fs.String("repo", "", "repository of the test project (default: AIPLOY_SELFCHECK_REPO or selfcheck_repo in the configuration)")
	composePath := fs.String("compose-path", "", "compose file in the repository (default: compose.yaml)")
	env := fs.String("env", selfcheckEnv, "environment of the test project")
	branch := fs.String("branch", "", "branch of the deployment (default: the default branch of the project)")
	timeout := fs.Duration("timeout", 10*time.Minute, "maximum wait time for the deployment")
	keep := fs.Bool("keep", false, "do not destroy the environment (for the analysis)")
	destroyProject := fs.Bool("destroy-project", false, "destroy the test project too (the next run needs another name)")
	requireDeploy := fs.Bool("require-deploy", false, "a deployment that did not run is an error")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("selfcheck takes no positional arguments")
	}
	repoURL := *repo
	if repoURL == "" {
		repoURL = c.cfg.SelfcheckRepo
	}

	fmt.Printf("Selbsttest: %s\n", c.cfg.API)

	var failed []string
	report := func(step selfcheckStep) {
		fmt.Println(step)
		if !step.ok && !step.skip {
			failed = append(failed, step.name)
		}
	}

	// 1. The API answers.
	if _, _, err := c.call("GET", "/v1/ping", nil); err != nil {
		report(selfcheckStep{name: "API erreichbar", err: err})
		return fmt.Errorf("der Selbsttest ist fehlgeschlagen: die Plattform antwortet nicht: %w", err)
	}
	report(selfcheckStep{name: "API erreichbar", ok: true})

	// 2. The token is accepted.
	who, _, err := c.call("GET", "/v1/whoami", nil)
	if err != nil {
		report(selfcheckStep{name: "Token gültig", err: err})
		return fmt.Errorf("der Selbsttest ist fehlgeschlagen: das Token wird nicht angenommen: %w", err)
	}
	role, _ := nestedString(who, "role")
	name, _ := nestedString(who, "name")
	note := ""
	if name != "" || role != "" {
		note = strings.TrimSpace(name + " (" + role + ")")
	}
	report(selfcheckStep{name: "Token gültig", ok: true, note: note})

	// 3. The platform is healthy.
	health, status, err := c.call("GET", "/v1/health", nil)
	if err != nil && status == 0 {
		report(selfcheckStep{name: "Plattform gesund", err: err})
		return fmt.Errorf("der Selbsttest ist fehlgeschlagen: die Plattform antwortet nicht: %w", err)
	}
	if status != 200 {
		report(selfcheckStep{name: "Plattform gesund", err: fmt.Errorf("HTTP %d: %s", status, selfcheckChecks(health))})
	} else {
		report(selfcheckStep{name: "Plattform gesund", ok: true, note: selfcheckChecks(health)})
	}

	// 4. The HTTPS URL of the API verifies against the configured CA.
	rootPEM, err := c.rootPEM()
	switch {
	case err != nil:
		report(selfcheckStep{name: "API-HTTPS gegen die CA geprüft", err: err})
	case !strings.HasPrefix(c.cfg.API, "https://"):
		// Without TLS there is no chain to verify — the platform serves
		// HTTPS only (a plain http URL is a test setup).
		report(selfcheckStep{name: "API-HTTPS gegen die CA geprüft", skip: true,
			note: "die API ist nicht über HTTPS konfiguriert (" + c.cfg.API + ")"})
	default:
		leaf, err := client.CheckServerTrust(c.cfg.API, rootPEM, c.cfg.ClientCert, c.cfg.ClientKey)
		if err != nil {
			report(selfcheckStep{name: "API-HTTPS gegen die CA geprüft", err: err})
		} else {
			note := leaf.Subject.CommonName
			if note == "" {
				note = leaf.Subject.String()
			}
			note = fmt.Sprintf("%s, gültig bis %s", note, leaf.NotAfter.UTC().Format(time.RFC3339))
			if c.cfg.CAFile == "" {
				note += " (ohne CA-Datei: die Systemzertifikate gelten)"
			}
			report(selfcheckStep{name: "API-HTTPS gegen die CA geprüft", ok: true, note: note})
		}
	}

	// 5. The test project: create, deploy, check, destroy.
	repoStep := selfcheckProjectStep(c, *project, *env, *branch, *composePath, repoURL, *timeout, *keep, *destroyProject)
	if repoStep.skip && *requireDeploy {
		// The deployment is part of the self-test — a step that did not
		// run is an error here.
		repoStep.skip = false
		repoStep.err = fmt.Errorf("das Deployment lief nicht: %s", repoStep.note)
		repoStep.note = ""
	}
	report(repoStep)

	if len(failed) > 0 {
		fmt.Println("Selbsttest: FEHLER")
		return fmt.Errorf("der Selbsttest ist fehlgeschlagen: %s", strings.Join(failed, ", "))
	}
	fmt.Println("Selbsttest: OK")
	return nil
}

// selfcheckChecks renders the checks of the health answer for the output.
func selfcheckChecks(health map[string]any) string {
	checks, ok := health["checks"].(map[string]any)
	if !ok {
		return ""
	}
	parts := []string{}
	for _, k := range []string{"docker", "caddy", "disk"} {
		if v, ok := checks[k]; ok {
			parts = append(parts, fmt.Sprintf("%s: %v", k, v))
		}
	}
	return strings.Join(parts, ", ")
}

// rootPEM reads the configured CA file (nil: the system roots are used).
func (c *Client) rootPEM() ([]byte, error) {
	if c.cfg.CAFile == "" {
		return nil, nil
	}
	data, err := os.ReadFile(c.cfg.CAFile)
	if err != nil {
		return nil, fmt.Errorf("die CA-Datei %s ist nicht lesbar: %w", c.cfg.CAFile, err)
	}
	return data, nil
}

// selfcheckProjectStep runs the project part of the self-test: the test
// project is created (or reused), the environment is deployed, the URL of
// the environment is checked against the CA and the environment is
// destroyed again.
func selfcheckProjectStep(c *Client, project, env, branch, composePath, repoURL string, timeout time.Duration, keep, destroyProject bool) selfcheckStep {
	step := selfcheckStep{name: "Testprojekt " + project}
	if repoURL == "" {
		step.skip = true
		step.note = "kein Test-Repository konfiguriert (--repo, AIPLOY_SELFCHECK_REPO oder selfcheck_repo in der Konfiguration)"
		return step
	}
	rootPEM, err := c.rootPEM()
	if err != nil {
		step.err = err
		return step
	}

	// The names are escaped for the path — a name with a slash must not
	// address another resource.
	projectPath := url.PathEscape(project)
	envPath := url.PathEscape(env)

	// The project: created when it does not exist, reused otherwise (the
	// platform has no endpoint to restore a deleted project — a leftover
	// of an earlier run would block the name).
	if _, _, err := c.call("GET", "/v1/projects/"+projectPath, nil); err != nil {
		body := map[string]any{"name": project, "repo_url": repoURL}
		if composePath != "" {
			body["compose_path"] = composePath
		}
		if branch != "" {
			body["default_branch"] = branch
		}
		if _, _, err := c.call("POST", "/v1/projects", body); err != nil {
			step.err = fmt.Errorf("das Testprojekt konnte nicht angelegt werden: %w", err)
			return step
		}
	} else {
		step.note = "das Testprojekt existierte bereits und wurde weiterverwendet"
	}

	// The environment: a leftover of an earlier run is destroyed first.
	if _, _, err := c.call("GET", "/v1/projects/"+projectPath+"/environments/"+envPath, nil); err == nil {
		if _, _, err := c.call("DELETE", "/v1/projects/"+projectPath+"/environments/"+envPath, nil); err != nil {
			step.err = fmt.Errorf("die alte Testumgebung konnte nicht zerstört werden: %w", err)
			return step
		}
	}
	if _, _, err := c.call("POST", "/v1/projects/"+projectPath+"/environments/"+envPath, map[string]any{}); err != nil {
		step.err = fmt.Errorf("die Testumgebung konnte nicht angelegt werden: %w", err)
		return step
	}

	// The deployment.
	depBody := map[string]any{}
	if branch != "" {
		depBody["ref"] = branch
	}
	dep, _, err := c.call("POST", "/v1/projects/"+projectPath+"/environments/"+envPath+"/deployments", depBody)
	if err != nil {
		step.err = fmt.Errorf("das Deployment konnte nicht gestartet werden: %w", err)
		return step
	}
	depID, _ := nestedString(dep, "deployment", "id")
	if depID == "" {
		step.err = fmt.Errorf("das Deployment hat keine ID")
		return step
	}
	depPath := url.PathEscape(depID)

	// Wait for the result.
	deadline := time.Now().Add(timeout)
	for {
		res, _, err := c.call("GET", "/v1/deployments/"+depPath, nil)
		if err != nil {
			step.err = fmt.Errorf("der Status des Deployments war nicht abrufbar: %w", err)
			break
		}
		state, _ := nestedString(res, "deployment", "state")
		switch state {
		case "succeeded":
			// The URL of the environment against the CA.
			envRes, _, err := c.call("GET", "/v1/projects/"+projectPath+"/environments/"+envPath, nil)
			if err != nil {
				step.err = fmt.Errorf("die Testumgebung war nicht abrufbar: %w", err)
				break
			}
			url, _ := nestedString(envRes, "environment", "url")
			if url == "" {
				step.err = fmt.Errorf("die Testumgebung hat keine URL")
				break
			}
			leaf, err := client.CheckServerTrust(url, rootPEM, c.cfg.ClientCert, c.cfg.ClientKey)
			if err != nil {
				step.err = fmt.Errorf("die URL der Testumgebung verifiziert nicht gegen die CA: %w", err)
				break
			}
			step.ok = true
			step.note = url + " (" + leaf.Subject.CommonName + ")"
		case "failed", "error":
			step.err = fmt.Errorf("das Deployment ist fehlgeschlagen: %s", selfcheckDeploymentError(res))
		default:
			if time.Now().After(deadline) {
				step.err = fmt.Errorf("das Deployment hat die Wartezeit überschritten (Status: %s)", state)
			} else {
				time.Sleep(2 * time.Second)
				continue
			}
		}
		break
	}

	// The cleanup: the environment is destroyed again (the project stays —
	// the next run reuses it).
	if keep {
		if step.ok {
			step.note += " (die Umgebung wurde nicht zerstört: --keep)"
		}
		return step
	}
	if _, _, err := c.call("DELETE", "/v1/projects/"+projectPath+"/environments/"+envPath, nil); err != nil {
		if step.err == nil {
			step.err = fmt.Errorf("die Testumgebung konnte nicht zerstört werden: %w", err)
		}
		return step
	}
	if destroyProject {
		if _, _, err := c.call("DELETE", "/v1/projects/"+projectPath, nil); err != nil && step.err == nil {
			step.err = fmt.Errorf("das Testprojekt konnte nicht zerstört werden: %w", err)
		}
	}
	return step
}

// selfcheckDeploymentError renders the error of a failed deployment (code,
// message and details).
func selfcheckDeploymentError(res map[string]any) string {
	dep, ok := res["deployment"].(map[string]any)
	if !ok {
		return "unbekannter Fehler"
	}
	e, ok := dep["error"].(map[string]any)
	if !ok {
		return "unbekannter Fehler"
	}
	msg := fmt.Sprintf("%v: %v", e["code"], e["message"])
	if d, ok := e["details"]; ok && d != nil {
		msg += fmt.Sprintf(" (%v)", d)
	}
	return msg
}
