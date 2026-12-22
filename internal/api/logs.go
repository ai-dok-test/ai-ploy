package api

// Environment and platform logs with downloads (phase D, spec 07 §4.4).
// The route block of this feature is registerLogsRoutes; the handlers live
// here and in internal/deploy/logs.go (the journal reader).

import (
	"fmt"
	"net/http"
	"os"
	"strings"
)

// registerLogsRoutes registers the log routes of spec 07 §4.4.
func (s *Server) registerLogsRoutes(mux *http.ServeMux) {}

func (s *Server) getLogs(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	d, ok := s.st.DeploymentByID(id)
	if !ok {
		writeErr(w, 404, "not_found", "Deployment not found", "", nil)
		return
	}
	tok, _ := tokenFrom(r)
	if tok.Role == "agent" && tok.ScopeProject != "" && tok.ScopeProject != d.Project {
		writeErr(w, 404, "not_found", "Deployment not found", "", nil)
		return
	}
	stream := r.URL.Query().Get("stream")
	tail := 200
	if v := r.URL.Query().Get("tail"); v != "" {
		fmt.Sscanf(v, "%d", &tail)
	}
	if tail <= 0 || tail > 5000 {
		tail = 200
	}
	service := r.URL.Query().Get("service")
	var text string
	if stream == "build" {
		data, _ := os.ReadFile(d.BuildLogPath)
		text = tailStr(string(data), tail)
	} else {
		svc := service
		out, err := s.mgr.Logs(d.Project, d.Env, d.Branch, svc, tail)
		if err != nil {
			writeErr(w, 404, "not_found", err.Error(), "", nil)
			return
		}
		text = out
	}
	// Secret-Werte in Logs maskieren (Defense-in-depth gegen versehentliche Ausgabe).
	if env2, ok2 := s.st.EnvironmentByBranch(d.Project, d.Env, d.Branch); ok2 {
		if sm, err := s.st.SecretsMap(env2.ID); err == nil {
			for _, v := range sm {
				if len(v) >= 4 {
					text = strings.ReplaceAll(text, v, "***")
				}
			}
		}
	}
	writeJSON(w, 200, map[string]any{"deployment_id": id, "stream": stream, "logs": text})
}

func tailStr(s string, n int) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}
