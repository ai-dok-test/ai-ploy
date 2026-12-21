package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
)

// Minimal MCP server over stdio (JSON-RPC, line-based).
// Supports: initialize, ping, tools/list, tools/call.

type rpcMsg struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      any             `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type toolDef struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	InputSchema any    `json:"inputSchema"`
}

func objSchema(props map[string]any, required ...string) map[string]any {
	return map[string]any{
		"type":                 "object",
		"properties":           props,
		"required":             required,
		"additionalProperties": false,
	}
}

func strProp(desc string) map[string]any {
	return map[string]any{"type": "string", "description": desc}
}

func toolsList() []toolDef {
	return []toolDef{
		{"aiploy_whoami", "Shows identity and rights of the configured token.", objSchema(map[string]any{})},
		{"aiploy_project_create", "Create a project (returns a deploy key for private repos).", objSchema(map[string]any{
			"name": strProp("Project name"), "repo_url": strProp("Git URL (ssh or https)"), "default_branch": strProp("optional, default main"),
		}, "name", "repo_url")},
		{"aiploy_project_verify", "Check whether the repository is readable.", objSchema(map[string]any{"project": strProp("Project")}, "project")},
		{"aiploy_project_list", "List projects.", objSchema(map[string]any{})},
		{"aiploy_env_create", "Create an environment (dev, preview or beta). With env=dev and a branch, a branch environment with its own URL is created.", objSchema(map[string]any{
			"project": strProp("Project"), "env": strProp("dev|preview|beta"), "branch": strProp("optional branch (dev only)"),
		}, "project", "env")},
		{"aiploy_env_status", "Status of an environment (URL, SHA, errors).", objSchema(map[string]any{
			"project": strProp("Project"), "env": strProp("dev|preview|beta|dev-<slug>"),
		}, "project", "env")},
		{"aiploy_env_deploy", "Start a deployment. In dev with ref (branch).", objSchema(map[string]any{
			"project": strProp("Project"), "env": strProp("dev|preview|beta|dev-<slug>"), "ref": strProp("Branch/tag (dev only)"),
		}, "project", "env")},
		{"aiploy_deployment_status", "Status of a deployment.", objSchema(map[string]any{"deployment_id": strProp("Deployment ID")}, "deployment_id")},
		{"aiploy_deployment_cancel", "Cancel a queued or running deployment.", objSchema(map[string]any{
			"deployment_id": strProp("Deployment ID"),
		}, "deployment_id")},
		{"aiploy_env_logs", "Logs of an environment (stream=build|run).", objSchema(map[string]any{
			"project": strProp("Project"), "env": strProp("dev|preview|beta|dev-<slug>"), "stream": strProp("build|run"), "tail": map[string]any{"type": "integer"}, "service": strProp("optional Service"),
		}, "project", "env")},
		{"aiploy_env_rollback", "Roll back to previous or a SHA.", objSchema(map[string]any{
			"project": strProp("Project"), "env": strProp("dev|preview|beta|dev-<slug>"), "to": strProp("previous or SHA"),
		}, "project", "env")},
		{"aiploy_env_destroy", "Destroy an environment.", objSchema(map[string]any{
			"project": strProp("Project"), "env": strProp("dev|preview|beta|dev-<slug>"),
		}, "project", "env")},
		{"aiploy_secret_set", "Set secrets (values are never returned).", objSchema(map[string]any{
			"project": strProp("Project"), "env": strProp("dev|preview|beta|dev-<slug>"), "secrets": map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}},
		}, "project", "env", "secrets")},
		{"aiploy_health", "Reports the platform health (Docker, Caddy, disk).", objSchema(map[string]any{})},
		{"aiploy_backup_list", "Lists the restic volume backups of an environment; backups exist only for beta.", objSchema(map[string]any{
			"project": strProp("Project"), "env": strProp("Environment (beta)"),
		}, "project", "env")},
		{"aiploy_backup_create", "Creates a restic volume backup of an environment (operator only, beta only).", objSchema(map[string]any{
			"project": strProp("Project"), "env": strProp("Environment (beta)"),
		}, "project", "env")},
		{"aiploy_backup_restore", "Restores a volume backup of an environment (operator only, beta only) and redeploys the environment afterwards.", objSchema(map[string]any{
			"project": strProp("Project"), "env": strProp("Environment (beta)"), "backup_id": strProp("Snapshot ID from aiploy_backup_list"),
		}, "project", "env", "backup_id")},
	}
}

func argString(args map[string]any, key string) string {
	if v, ok := args[key].(string); ok {
		return v
	}
	return ""
}

func (c *Client) callTool(name string, args map[string]any) (map[string]any, int, error) {
	switch name {
	case "aiploy_whoami":
		return c.call("GET", "/v1/whoami", nil)
	case "aiploy_project_create":
		body := map[string]any{"name": argString(args, "name"), "repo_url": argString(args, "repo_url")}
		if v := argString(args, "default_branch"); v != "" {
			body["default_branch"] = v
		}
		return c.call("POST", "/v1/projects", body)
	case "aiploy_project_verify":
		return c.call("POST", "/v1/projects/"+argString(args, "project")+"/verify", map[string]any{})
	case "aiploy_project_list":
		return c.call("GET", "/v1/projects", nil)
	case "aiploy_env_create":
		body := map[string]any{}
		if v := argString(args, "branch"); v != "" {
			body["branch"] = v
		}
		return c.call("POST", "/v1/projects/"+argString(args, "project")+"/environments/"+argString(args, "env"), body)
	case "aiploy_env_status":
		return c.call("GET", "/v1/projects/"+argString(args, "project")+"/environments/"+argString(args, "env"), nil)
	case "aiploy_env_deploy":
		body := map[string]any{}
		if v := argString(args, "ref"); v != "" {
			body["ref"] = v
		}
		return c.call("POST", "/v1/projects/"+argString(args, "project")+"/environments/"+argString(args, "env")+"/deployments", body)
	case "aiploy_deployment_status":
		return c.call("GET", "/v1/deployments/"+argString(args, "deployment_id"), nil)
	case "aiploy_deployment_cancel":
		return c.call("POST", "/v1/deployments/"+argString(args, "deployment_id")+"/cancel", map[string]any{})
	case "aiploy_env_logs":
		// Determine the current deployment ID via the environment status.
		st, _, err := c.call("GET", "/v1/projects/"+argString(args, "project")+"/environments/"+argString(args, "env"), nil)
		if err != nil {
			return nil, 0, err
		}
		depID, _ := nestedString(st, "environment", "current", "deployment_id")
		if depID == "" {
			return nil, 0, fmt.Errorf("no current deployment")
		}
		stream := argString(args, "stream")
		if stream == "" {
			stream = "run"
		}
		path := "/v1/deployments/" + depID + "/logs?stream=" + stream
		if v, ok := args["tail"].(float64); ok && v > 0 {
			path += fmt.Sprintf("&tail=%d", int(v))
		}
		if v := argString(args, "service"); v != "" {
			path += "&service=" + v
		}
		return c.call("GET", path, nil)
	case "aiploy_env_rollback":
		body := map[string]any{}
		if v := argString(args, "to"); v != "" {
			body["to"] = v
		}
		return c.call("POST", "/v1/projects/"+argString(args, "project")+"/environments/"+argString(args, "env")+"/rollback", body)
	case "aiploy_env_destroy":
		return c.call("DELETE", "/v1/projects/"+argString(args, "project")+"/environments/"+argString(args, "env"), nil)
	case "aiploy_secret_set":
		secrets := map[string]any{}
		if m, ok := args["secrets"].(map[string]any); ok {
			for k, v := range m {
				secrets[k] = v
			}
		}
		return c.call("PUT", "/v1/projects/"+argString(args, "project")+"/environments/"+argString(args, "env")+"/secrets", map[string]any{"secrets": secrets})
	case "aiploy_health":
		return c.call("GET", "/v1/health", nil)
	case "aiploy_backup_list":
		return c.call("GET", "/v1/projects/"+argString(args, "project")+"/environments/"+argString(args, "env")+"/backups", nil)
	case "aiploy_backup_create":
		return c.call("POST", "/v1/projects/"+argString(args, "project")+"/environments/"+argString(args, "env")+"/backups", map[string]any{})
	case "aiploy_backup_restore":
		return c.call("POST", "/v1/projects/"+argString(args, "project")+"/environments/"+argString(args, "env")+"/backups/"+argString(args, "backup_id")+"/restore", map[string]any{})
	}
	return nil, 0, fmt.Errorf("unknown tool %s", name)
}

func writeRPC(w *bufio.Writer, v any) {
	data, _ := json.Marshal(v)
	_, _ = w.Write(append(data, '\n'))
	_ = w.Flush()
}

func runMCP() {
	cfg, err := loadConfig()
	if err != nil {
		fmt.Fprintln(os.Stderr, "aiploy mcp:", err)
		os.Exit(2)
	}
	client, err := newClient(cfg)
	if err != nil {
		fmt.Fprintln(os.Stderr, "aiploy mcp:", err)
		os.Exit(2)
	}
	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 1024*1024), 1024*1024)
	out := bufio.NewWriter(os.Stdout)
	for scanner.Scan() {
		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}
		var msg rpcMsg
		if err := json.Unmarshal(line, &msg); err != nil {
			continue
		}
		switch msg.Method {
		case "initialize":
			writeRPC(out, map[string]any{
				"jsonrpc": "2.0", "id": msg.ID,
				"result": map[string]any{
					"protocolVersion": "2024-11-05",
					"capabilities":    map[string]any{"tools": map[string]any{}},
					"serverInfo":      map[string]any{"name": "aiploy", "version": "0.1.0"},
				},
			})
		case "ping":
			if msg.ID != nil {
				writeRPC(out, map[string]any{"jsonrpc": "2.0", "id": msg.ID, "result": map[string]any{}})
			}
		case "tools/list":
			writeRPC(out, map[string]any{"jsonrpc": "2.0", "id": msg.ID, "result": map[string]any{"tools": toolsList()}})
		case "tools/call":
			var params struct {
				Name      string         `json:"name"`
				Arguments map[string]any `json:"arguments"`
			}
			_ = json.Unmarshal(msg.Params, &params)
			res, _, callErr := client.callTool(params.Name, params.Arguments)
			text := ""
			isErr := false
			if callErr != nil {
				text = callErr.Error()
				isErr = true
			} else {
				data, _ := json.MarshalIndent(res, "", "  ")
				text = string(data)
			}
			writeRPC(out, map[string]any{
				"jsonrpc": "2.0", "id": msg.ID,
				"result": map[string]any{
					"content": []map[string]any{{"type": "text", "text": text}},
					"isError": isErr,
				},
			})
		default:
			// ignore notifications/* and unknown methods without an ID
			if msg.ID != nil {
				writeRPC(out, map[string]any{
					"jsonrpc": "2.0", "id": msg.ID,
					"error": map[string]any{"code": -32601, "message": "method not found: " + msg.Method},
				})
			}
		}
	}
}
