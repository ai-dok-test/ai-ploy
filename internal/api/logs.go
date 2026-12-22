package api

// Environment and platform logs with downloads (phase D, spec 07 §4.4).
// The route block of this feature is registerLogsRoutes; the text sources
// and the caps live in internal/deploy/logs.go (the compose logs call and
// the journal reader).

import (
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"aiploy/internal/deploy"
	"aiploy/internal/store"
)

// registerLogsRoutes registers the log routes of spec 07 §4.4. The route of
// the deployment logs stays registered in Handler() since the first release;
// getLogs below only gains the download and the truncated field.
func (s *Server) registerLogsRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /v1/projects/{p}/environments/{env}/logs", s.auth(s.getEnvLogs, false))
	mux.HandleFunc("GET /v1/platform/logs", s.auth(s.getPlatformLogs, false))
}

// logTailParam parses the tail query parameter of the log endpoints
// (spec 07 §4.4: default 500, at most 5000 lines). A value that is not a
// positive number falls back to the default; a larger one is capped, so the
// raw value never reaches a command or the response beyond the maximum.
func logTailParam(raw string) int {
	tail := 500
	if v, err := strconv.Atoi(raw); err == nil && v > 0 {
		tail = v
	}
	if tail > deploy.MaxLogLines {
		tail = deploy.MaxLogLines
	}
	return tail
}

// logSinceParam reads the since query parameter of the platform logs (a Go
// duration such as 24h or 30m, or an RFC 3339 time) and returns the start of
// the window. The caller formats the result with Go as RFC 3339 for the
// journalctl arguments — the raw parameter itself never reaches the argument
// list, so an injection attempt fails here as a 400. An empty parameter
// means the last 24 hours.
func logSinceParam(raw string) (time.Time, bool) {
	if raw == "" {
		return time.Now().Add(-24 * time.Hour), true
	}
	if t, err := time.Parse(time.RFC3339, raw); err == nil {
		return t, true
	}
	// A duration must be positive: a negative one would name a future start.
	if d, err := time.ParseDuration(raw); err == nil && d > 0 {
		return time.Now().Add(-d), true
	}
	return time.Time{}, false
}

// logStamp is the timestamp in a download file name (§4.4, second
// resolution, UTC — it carries no secret value).
func logStamp() string { return time.Now().UTC().Format("20060102-150405") }

// maskSecretValues replaces every value of at least 4 characters with "***"
// (SEC-08 defense in depth: a secret value never appears in a log output).
func maskSecretValues(text string, values []string) string {
	for _, v := range values {
		if len(v) >= 4 {
			text = strings.ReplaceAll(text, v, "***")
		}
	}
	return text
}

// envSecretValues returns the secret values of one environment (for the
// masking of its logs).
func (s *Server) envSecretValues(env store.Environment) []string {
	sm, err := s.st.SecretsMap(env.ID)
	if err != nil {
		return nil
	}
	values := make([]string, 0, len(sm))
	for _, v := range sm {
		values = append(values, v)
	}
	return values
}

// allSecretValues returns the secret values of every environment: the
// platform journals can mention the secret of any environment (§4.4).
func (s *Server) allSecretValues() []string {
	envs, err := s.st.ListEnvironments()
	if err != nil {
		return nil
	}
	var values []string
	for _, e := range envs {
		values = append(values, s.envSecretValues(e)...)
	}
	return values
}

// writeLogDownload streams a log text as a file download (§4.4). The file
// name carries only source and timestamp — a secret value must never appear
// in it.
func (s *Server) writeLogDownload(w http.ResponseWriter, r *http.Request, tok store.Token, text, filename, resource string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(text))
	// Every download is audited (§4.4) with the source as resource.
	s.audit(r, tok, "log.export", resource, http.StatusOK)
}

// getEnvLogs serves GET /v1/projects/{p}/environments/{env}/logs (§4.4):
// the container output of the environment from the compose logs call of the
// pipeline (base project or active slot), masked with the environment's
// secret values. The permission is the one of the deployment logs, but
// production stays operator only.
func (s *Server) getEnvLogs(w http.ResponseWriter, r *http.Request) {
	tok, _ := tokenFrom(r)
	project := r.PathValue("p")
	if !scopeOK(w, r, project) {
		return
	}
	env, ok := s.resolveEnv(project, envKindFromPath(r))
	if !ok {
		writeErr(w, 404, "not_found", "Environment not found", "", nil)
		return
	}
	// Production is hidden from everyone but the operator (§4.3). The check
	// reads the kind of the environment, so it holds as soon as the name
	// parser of api.go knows the kind production.
	if productionHidden(tok, env.Kind) {
		writeErr(w, 403, "forbidden", "Production is reserved to the operator", "", nil)
		return
	}
	q := r.URL.Query()
	tail := logTailParam(q.Get("tail"))
	service := q.Get("service")
	raw, err := deploy.EnvLogText(s.mgr, project, env.Kind, env.Branch, service, tail)
	if err != nil {
		writeErr(w, 404, "not_found", err.Error(), "", nil)
		return
	}
	source := project + "/" + r.PathValue("env")
	// Mask first, cap second: the byte cap cuts in the middle of a line,
	// and a secret value must never be split into two visible halves.
	text, truncated := deploy.CapLogText(maskSecretValues(raw, s.envSecretValues(env)), tail, deploy.MaxLogBytes)
	if q.Get("download") == "1" {
		s.writeLogDownload(w, r, tok, text, project+"-"+r.PathValue("env")+"-logs-"+logStamp()+".txt", source)
		return
	}
	writeJSON(w, 200, map[string]any{"source": source, "tail": tail, "truncated": truncated, "logs": text})
}

// getPlatformLogs serves GET /v1/platform/logs (§4.4, operator only): the
// journal of a platform unit via journalctl, masked with the secret values
// of all environments. The unit names are fixed; only the validated since
// and tail values are interpolated into the arguments.
func (s *Server) getPlatformLogs(w http.ResponseWriter, r *http.Request) {
	if !requireOperator(w, r) {
		return
	}
	tok, _ := tokenFrom(r)
	q := r.URL.Query()
	source := q.Get("source")
	if source == "" {
		source = "aiployd"
	}
	// The source decides the unit; a name outside the fixed set is refused
	// before any command is built.
	unit, ok := deploy.PlatformUnit(source)
	if !ok {
		writeErr(w, 400, "invalid_request", "source must be aiployd, caddy or aiploy-firewall", "", nil)
		return
	}
	start, ok := logSinceParam(q.Get("since"))
	if !ok {
		writeErr(w, 400, "invalid_request", "since must be a duration (e.g. 24h) or an RFC 3339 time", "", nil)
		return
	}
	tail := logTailParam(q.Get("tail"))
	text, err := deploy.JournalLogs(unit, start.UTC().Format(time.RFC3339), tail)
	if err != nil {
		writeErr(w, 500, "internal", "Reading the journal failed: "+err.Error(), "", nil)
		return
	}
	// Mask first, cap second (see getEnvLogs).
	text, truncated := deploy.CapLogText(maskSecretValues(text, s.allSecretValues()), tail, deploy.MaxLogBytes)
	if q.Get("download") == "1" {
		s.writeLogDownload(w, r, tok, text, "aiploy-"+source+"-"+logStamp()+".log", source)
		return
	}
	writeJSON(w, 200, map[string]any{"source": source, "tail": tail, "truncated": truncated, "logs": text})
}

// getLogs serves GET /v1/deployments/{id}/logs (first release). It gains
// the download of §4.4 and the truncated field; the existing response
// fields stay unchanged.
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
	q := r.URL.Query()
	stream := q.Get("stream")
	// As in the first release the default is 200 lines; the caps of §10 are
	// 5000 lines and 2 MiB.
	tail := 200
	if v := q.Get("tail"); v != "" {
		fmt.Sscanf(v, "%d", &tail)
	}
	if tail <= 0 || tail > deploy.MaxLogLines {
		tail = 200
	}
	var raw string
	if stream == "build" {
		data, _ := os.ReadFile(d.BuildLogPath)
		raw = string(data)
	} else {
		var err error
		raw, err = deploy.EnvLogText(s.mgr, d.Project, d.Env, d.Branch, q.Get("service"), tail)
		if err != nil {
			writeErr(w, 404, "not_found", err.Error(), "", nil)
			return
		}
	}
	// Secret-Werte in Logs maskieren (Defense-in-depth gegen versehentliche
	// Ausgabe) — before the caps, so that a cut cannot split a value.
	if env2, ok2 := s.st.EnvironmentByBranch(d.Project, d.Env, d.Branch); ok2 {
		raw = maskSecretValues(raw, s.envSecretValues(env2))
	}
	text, truncated := deploy.CapLogText(raw, tail, deploy.MaxLogBytes)
	if q.Get("download") == "1" {
		kind := "logs"
		if stream == "build" {
			kind = "build"
		}
		s.writeLogDownload(w, r, tok, text, d.Project+"-"+d.Env+"-"+kind+"-"+logStamp()+".txt",
			envResource(d.Project, d.Env, d.Branch))
		return
	}
	writeJSON(w, 200, map[string]any{"deployment_id": id, "stream": stream, "logs": text, "truncated": truncated})
}
