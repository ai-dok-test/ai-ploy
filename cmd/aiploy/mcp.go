package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
)

// Minimaler MCP-Server über stdio (JSON-RPC, zeilenbasiert).
// Unterstützt: initialize, ping, tools/list, tools/call.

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
		{"aiploy_whoami", "Zeigt Identität und Rechte des konfigurierten Tokens.", objSchema(map[string]any{})},
		{"aiploy_project_create", "Legt ein Projekt an (Gibt Deploy-Key für private Repos zurück).", objSchema(map[string]any{
			"name": strProp("Projektname"), "repo_url": strProp("Git-URL (ssh oder https)"), "default_branch": strProp("optional, Standard main"),
		}, "name", "repo_url")},
		{"aiploy_project_verify", "Prüft, ob das Repository lesbar ist.", objSchema(map[string]any{"project": strProp("Projekt")}, "project")},
		{"aiploy_project_list", "Listet Projekte.", objSchema(map[string]any{})},
		{"aiploy_env_create", "Legt eine Umgebung an (dev, preview oder beta).", objSchema(map[string]any{
			"project": strProp("Projekt"), "env": strProp("dev|preview|beta"),
		}, "project", "env")},
		{"aiploy_env_status", "Status einer Umgebung (URL, SHA, Fehler).", objSchema(map[string]any{
			"project": strProp("Projekt"), "env": strProp("dev|preview|beta"),
		}, "project", "env")},
		{"aiploy_env_deploy", "Startet ein Deployment. In dev mit ref (Branch).", objSchema(map[string]any{
			"project": strProp("Projekt"), "env": strProp("dev|preview|beta"), "ref": strProp("Branch/Tag (nur dev)"),
		}, "project", "env")},
		{"aiploy_deployment_status", "Status eines Deployments.", objSchema(map[string]any{"deployment_id": strProp("Deployment-ID")}, "deployment_id")},
		{"aiploy_env_logs", "Logs einer Umgebung (stream=build|run).", objSchema(map[string]any{
			"project": strProp("Projekt"), "env": strProp("Umgebung"), "stream": strProp("build|run"), "tail": map[string]any{"type": "integer"}, "service": strProp("optional Service"),
		}, "project", "env")},
		{"aiploy_env_rollback", "Rollback auf previous oder einen SHA.", objSchema(map[string]any{
			"project": strProp("Projekt"), "env": strProp("Umgebung"), "to": strProp("previous oder SHA"),
		}, "project", "env")},
		{"aiploy_env_destroy", "Zerstört eine Umgebung.", objSchema(map[string]any{
			"project": strProp("Projekt"), "env": strProp("Umgebung"),
		}, "project", "env")},
		{"aiploy_secret_set", "Setzt Secrets (Werte werden nie zurückgegeben).", objSchema(map[string]any{
			"project": strProp("Projekt"), "env": strProp("Umgebung"), "secrets": map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}},
		}, "project", "env", "secrets")},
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
		return c.call("POST", "/v1/projects/"+argString(args, "project")+"/environments/"+argString(args, "env"), map[string]any{})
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
	case "aiploy_env_logs":
		// Aktuelle Deployment-ID über den Umgebungsstatus ermitteln.
		st, _, err := c.call("GET", "/v1/projects/"+argString(args, "project")+"/environments/"+argString(args, "env"), nil)
		if err != nil {
			return nil, 0, err
		}
		depID, _ := nestedString(st, "environment", "current", "deployment_id")
		if depID == "" {
			return nil, 0, fmt.Errorf("kein aktuelles Deployment")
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
	}
	return nil, 0, fmt.Errorf("unbekanntes Werkzeug %s", name)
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
			// notifications/* und unbekannte Methoden ohne ID ignorieren
			if msg.ID != nil {
				writeRPC(out, map[string]any{
					"jsonrpc": "2.0", "id": msg.ID,
					"error": map[string]any{"code": -32601, "message": "method not found: " + msg.Method},
				})
			}
		}
	}
}
