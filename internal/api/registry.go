package api

// The endpoints of phase C7: private registry credentials and build secrets
// per project (operator only). Values are stored encrypted and are never
// returned — GET lists hosts with usernames and secret names only, exactly
// like the environment secrets (putSecrets/listSecrets as the model).
// Audit: registry.set, registry.delete, build_secret.set, build_secret.delete.

import (
	"net"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// registryHostRE accepts a registry host: a hostname with an optional port.
// No scheme, no path, no userinfo, no whitespace; a port is 1–65535.
var registryHostRE = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?(?::[0-9]{1,5})?$`)

// buildSecretNameRE is the name rule of the build secrets (up to 64
// characters, letters, digits, underscore and dot, not starting with a digit
// or a dot): the name is a BuildKit secret id and a file name in the work
// directory of the environment.
var buildSecretNameRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.]{0,63}$`)

// maxBuildSecretBytes is the size limit of one build secret value.
const maxBuildSecretBytes = 64 << 10

// maxBuildSecretsPerProject is the maximum number of build secrets of a
// project.
const maxBuildSecretsPerProject = 20

func (s *Server) registerRegistryRoutes(mux *http.ServeMux) {
	mux.HandleFunc("PUT /v1/projects/{p}/registry", s.auth(s.putRegistryCredential, true))
	mux.HandleFunc("GET /v1/projects/{p}/registry", s.authRead("read.registry.list", s.listRegistryCredentials))
	mux.HandleFunc("DELETE /v1/projects/{p}/registry/{host}", s.auth(s.deleteRegistryCredential, true))
	mux.HandleFunc("PUT /v1/projects/{p}/build-secrets", s.auth(s.putBuildSecrets, true))
	mux.HandleFunc("GET /v1/projects/{p}/build-secrets", s.authRead("read.build_secret.list", s.listBuildSecrets))
	mux.HandleFunc("DELETE /v1/projects/{p}/build-secrets/{name}", s.auth(s.deleteBuildSecret, true))
}

// registryProject checks the operator rule and the project (unknown and
// deleted projects are not found) for the C7 endpoints.
func (s *Server) registryProject(w http.ResponseWriter, r *http.Request) (string, bool) {
	if !requireOperator(w, r) {
		return "", false
	}
	projName := r.PathValue("p")
	if !scopeOK(w, r, projName) {
		return "", false
	}
	p, ok := s.st.ProjectByName(projName)
	if !ok || p.DeletedAt != "" {
		writeErr(w, 404, "not_found", "Project not found", "", nil)
		return "", false
	}
	return projName, true
}

// validRegistryHost validates a registry host: hostname with optional port,
// no scheme, no whitespace, a port in range if present.
func validRegistryHost(host string) bool {
	if !registryHostRE.MatchString(host) || len(host) > 253 {
		return false
	}
	if _, port, err := net.SplitHostPort(host); err == nil {
		n, perr := strconv.Atoi(port)
		if perr != nil || n < 1 || n > 65535 {
			return false
		}
	}
	return true
}

// registriesJSON lists the stored registry credentials of a project without
// the passwords (the pipeline reads them from the store itself).
func (s *Server) registriesJSON(projName string) ([]map[string]any, error) {
	auths, err := s.st.RegistryCredentials(projName)
	if err != nil {
		return nil, err
	}
	out := make([]map[string]any, 0, len(auths))
	for _, auth := range auths {
		out = append(out, map[string]any{"host": auth.Host, "username": auth.Username})
	}
	return out, nil
}

// putRegistryCredential stores (upserts) the credentials of one registry
// host: PUT /v1/projects/{p}/registry {"host", "username", "password"}.
func (s *Server) putRegistryCredential(w http.ResponseWriter, r *http.Request) {
	tok, _ := tokenFrom(r)
	projName, ok := s.registryProject(w, r)
	if !ok {
		return
	}
	var body struct {
		Host     string `json:"host"`
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := readJSON(w, r, &body); err != nil {
		writeErr(w, 400, "invalid_request", "Invalid JSON", "", nil)
		return
	}
	body.Host = strings.TrimSpace(body.Host)
	body.Username = strings.TrimSpace(body.Username)
	if body.Host == "" || body.Username == "" {
		writeErr(w, 400, "invalid_request", "host and username are required", "", nil)
		return
	}
	if !validRegistryHost(body.Host) {
		writeErr(w, 400, "invalid_registry_host",
			"host must be a hostname with an optional port (no scheme, no path, no whitespace)", "", nil)
		return
	}
	if err := s.st.SetRegistryCredential(projName, body.Host, body.Username, body.Password); err != nil {
		writeErr(w, 500, "internal", err.Error(), "", nil)
		return
	}
	s.audit(r, tok, "registry.set", projName+"/"+body.Host, 200)
	list, lerr := s.registriesJSON(projName)
	if lerr != nil {
		writeErr(w, 500, "internal", lerr.Error(), "", nil)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "registries": list})
}

// listRegistryCredentials lists the hosts with usernames — never the
// passwords: GET /v1/projects/{p}/registry.
func (s *Server) listRegistryCredentials(w http.ResponseWriter, r *http.Request) {
	projName, ok := s.registryProject(w, r)
	if !ok {
		return
	}
	list, err := s.registriesJSON(projName)
	if err != nil {
		writeErr(w, 500, "internal", err.Error(), "", nil)
		return
	}
	writeJSON(w, 200, map[string]any{"registries": list})
}

// deleteRegistryCredential removes the credentials of one host (idempotent):
// DELETE /v1/projects/{p}/registry/{host}.
func (s *Server) deleteRegistryCredential(w http.ResponseWriter, r *http.Request) {
	tok, _ := tokenFrom(r)
	projName, ok := s.registryProject(w, r)
	if !ok {
		return
	}
	host := r.PathValue("host")
	if !validRegistryHost(host) {
		writeErr(w, 400, "invalid_registry_host", "Invalid registry host", "", nil)
		return
	}
	if err := s.st.DeleteRegistryCredential(projName, host); err != nil {
		writeErr(w, 500, "internal", err.Error(), "", nil)
		return
	}
	s.audit(r, tok, "registry.delete", projName+"/"+host, 200)
	writeJSON(w, 200, map[string]any{"ok": true})
}

// putBuildSecrets stores (upserts) build secrets per name — the body is the
// map itself: PUT /v1/projects/{p}/build-secrets {"NPM_TOKEN": "..."}.
func (s *Server) putBuildSecrets(w http.ResponseWriter, r *http.Request) {
	tok, _ := tokenFrom(r)
	projName, ok := s.registryProject(w, r)
	if !ok {
		return
	}
	var body map[string]*string
	if err := readJSON(w, r, &body); err != nil {
		writeErr(w, 400, "invalid_request", "Invalid JSON: the body is a map of name -> value", "", nil)
		return
	}
	names := make([]string, 0, len(body))
	for name := range body {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if !buildSecretNameRE.MatchString(name) {
			writeErr(w, 400, "invalid_secret_name",
				"name must match [A-Za-z_][A-Za-z0-9_.]{0,63}: "+name, "", nil)
			return
		}
		value := body[name]
		if value == nil {
			writeErr(w, 400, "invalid_request", "values must be strings (delete with DELETE /v1/projects/{p}/build-secrets/{name})", "", nil)
			return
		}
		if len(*value) > maxBuildSecretBytes {
			writeErr(w, 400, "invalid_secret_value", "value is larger than 64 KiB: "+name, "", nil)
			return
		}
	}
	// The limit counts the project: existing names plus the new ones.
	existing, err := s.st.BuildSecretNames(projName)
	if err != nil {
		writeErr(w, 500, "internal", err.Error(), "", nil)
		return
	}
	known := map[string]bool{}
	for _, name := range existing {
		known[name] = true
	}
	count := len(known)
	for _, name := range names {
		if !known[name] {
			count++
		}
	}
	if count > maxBuildSecretsPerProject {
		writeErr(w, 400, "too_many_secrets",
			"a project may store at most "+strconv.Itoa(maxBuildSecretsPerProject)+" build secrets", "", nil)
		return
	}
	for _, name := range names {
		if err := s.st.SetBuildSecret(projName, name, *body[name]); err != nil {
			writeErr(w, 500, "internal", err.Error(), "", nil)
			return
		}
	}
	s.audit(r, tok, "build_secret.set", projName+"/"+strings.Join(names, ","), 200)
	keys, kerr := s.st.BuildSecretNames(projName)
	if kerr != nil {
		writeErr(w, 500, "internal", kerr.Error(), "", nil)
		return
	}
	if keys == nil {
		keys = []string{}
	}
	writeJSON(w, 200, map[string]any{"ok": true, "keys": keys})
}

// listBuildSecrets lists the names — never the values:
// GET /v1/projects/{p}/build-secrets.
func (s *Server) listBuildSecrets(w http.ResponseWriter, r *http.Request) {
	projName, ok := s.registryProject(w, r)
	if !ok {
		return
	}
	names, err := s.st.BuildSecretNames(projName)
	if err != nil {
		writeErr(w, 500, "internal", err.Error(), "", nil)
		return
	}
	if names == nil {
		names = []string{}
	}
	writeJSON(w, 200, map[string]any{"keys": names})
}

// deleteBuildSecret removes one build secret (idempotent):
// DELETE /v1/projects/{p}/build-secrets/{name}.
func (s *Server) deleteBuildSecret(w http.ResponseWriter, r *http.Request) {
	tok, _ := tokenFrom(r)
	projName, ok := s.registryProject(w, r)
	if !ok {
		return
	}
	name := r.PathValue("name")
	if !buildSecretNameRE.MatchString(name) {
		writeErr(w, 400, "invalid_secret_name", "Invalid build secret name", "", nil)
		return
	}
	if err := s.st.DeleteBuildSecret(projName, name); err != nil {
		writeErr(w, 500, "internal", err.Error(), "", nil)
		return
	}
	s.audit(r, tok, "build_secret.delete", projName+"/"+name, 200)
	writeJSON(w, 200, map[string]any{"ok": true})
}
