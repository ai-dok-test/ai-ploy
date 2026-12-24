package api

// The settings endpoints (phase D, spec 07 §4.1): GET /v1/settings shows
// every registered setting with its layer (default, file, database,
// environment), PUT /v1/settings changes the runtime settings. Both are
// operator only. The guarded reachability settings are rejected here with
// setting_readonly — they change through the guarded switch
// (PUT /v1/settings/proxy, also in this file, spec 07 §4.1.2).

import (
	"errors"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	"aiploy/internal/settings"
)

// registerGuardedSettingsRoutes registers the endpoints of the guarded
// switch (called from Handler; own function so the route block of api.go
// stays small). All operator only (spec 07 §4.1).
func (s *Server) registerGuardedSettingsRoutes(mux *http.ServeMux) {
	mux.HandleFunc("PUT /v1/settings/proxy", s.auth(s.putProxySettings, true))
	mux.HandleFunc("GET /v1/settings/pending", s.authRead("read.settings.pending", s.getSettingsPending))
	mux.HandleFunc("POST /v1/settings/pending/confirm", s.auth(s.confirmSettingsPending, true))
	mux.HandleFunc("POST /v1/settings/pending/revert", s.auth(s.revertSettingsPending, true))
}

// listSettings answers GET /v1/settings with every setting and its source
// plus the pending guarded switch (the persisted values plus the overlay —
// the overlay is a render-only overlay, the shown values are the stored
// ones).
func (s *Server) listSettings(w http.ResponseWriter, r *http.Request) {
	if !requireOperator(w, r) {
		return
	}
	if s.set == nil {
		writeErr(w, http.StatusServiceUnavailable, "settings_unavailable",
			"The live configuration is not active (no settings manager attached)", "", nil)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"settings": s.set.Get().List(),
		"pending":  s.set.Pending().Redacted(),
	})
}

// settingValueString converts a JSON value of the PUT body ("30", 30, true,
// "https://…") into the string the settings manager stores. Numbers must
// be integers, booleans become "true"/"false", strings pass as they are;
// anything else (null, objects, arrays) is an invalid request.
func settingValueString(key string, v any) (string, bool) {
	switch t := v.(type) {
	case string:
		return t, true
	case bool:
		if t {
			return "true", true
		}
		return "false", true
	case float64:
		if t != math.Trunc(t) || t < math.MinInt64 || t > math.MaxInt64 {
			return "", false
		}
		return strconv.FormatInt(int64(t), 10), true
	default:
		return "", false
	}
}

// putSettings answers PUT /v1/settings. The body is
// {"settings": {"monitor_interval_sec": 30}}. An invalid value changes
// nothing (all-or-nothing) and is answered with 400 invalid_setting; a
// successful change is audited as settings.set with the changed keys as
// resource — the key names only, never the values.
func (s *Server) putSettings(w http.ResponseWriter, r *http.Request) {
	if s.set == nil {
		writeErr(w, http.StatusServiceUnavailable, "settings_unavailable",
			"The live configuration is not active (no settings manager attached)", "", nil)
		return
	}
	tok, _ := tokenFrom(r)
	if !requireOperator(w, r) {
		return
	}
	var body struct {
		Settings map[string]any `json:"settings"`
	}
	if err := readJSON(w, r, &body); err != nil || body.Settings == nil {
		writeErr(w, http.StatusBadRequest, "invalid_request",
			`The body must be {"settings": {<key>: <value>, …}} with string, integer or boolean values`, "", nil)
		return
	}
	changes := make(map[string]string, len(body.Settings))
	for k, v := range body.Settings {
		str, ok := settingValueString(k, v)
		if !ok {
			writeErr(w, http.StatusBadRequest, "invalid_request",
				"The value of "+k+" must be a string, an integer or a boolean", "", nil)
			return
		}
		changes[k] = str
	}
	snap, changed, err := s.set.Set(changes)
	if err != nil {
		var se *settings.Error
		if errors.As(err, &se) {
			writeErr(w, se.Status, se.Code, se.Message, se.Hint, nil)
			return
		}
		writeErr(w, http.StatusInternalServerError, "internal", err.Error(), "", nil)
		return
	}
	if len(changed) > 0 {
		s.audit(r, tok, "settings.set", strings.Join(changed, ","), http.StatusOK)
	}
	writeJSON(w, http.StatusOK, map[string]any{"settings": snap.List(), "changed": changed})
}

// settingsError writes the typed error of the settings manager (the same
// mapping for every guarded-switch endpoint).
func settingsError(w http.ResponseWriter, err error) {
	var se *settings.Error
	if errors.As(err, &se) {
		writeErr(w, se.Status, se.Code, se.Message, se.Hint, nil)
		return
	}
	writeErr(w, http.StatusInternalServerError, "internal", err.Error(), "", nil)
}

// putProxySettings answers PUT /v1/settings/proxy (spec 07 §4.1.2): the
// guarded switch of the reachability settings. The body is
// {"settings": {...}, "confirm_seconds": 180}. A started switch is
// answered with 202 and the pending object — the generation included (the
// dashboard page needs it to show the state; it is a random marker, not a
// secret). The audit row settings.proxy_pending is written by the settings
// manager (the timer, the confirm and the revert audit from there as well).
func (s *Server) putProxySettings(w http.ResponseWriter, r *http.Request) {
	if s.set == nil {
		writeErr(w, http.StatusServiceUnavailable, "settings_unavailable",
			"The live configuration is not active (no settings manager attached)", "", nil)
		return
	}
	tok, _ := tokenFrom(r)
	if !requireOperator(w, r) {
		return
	}
	var body struct {
		Settings       map[string]any `json:"settings"`
		ConfirmSeconds int            `json:"confirm_seconds"`
	}
	if err := readJSON(w, r, &body); err != nil || body.Settings == nil {
		writeErr(w, http.StatusBadRequest, "invalid_request",
			`The body must be {"settings": {<key>: <value>, …}, "confirm_seconds": 180}`, "", nil)
		return
	}
	changes := make(map[string]string, len(body.Settings))
	for k, v := range body.Settings {
		str, ok := settingValueString(k, v)
		if !ok {
			writeErr(w, http.StatusBadRequest, "invalid_request",
				"The value of "+k+" must be a string, an integer or a boolean", "", nil)
			return
		}
		changes[k] = str
	}
	// The audit row settings.proxy_pending carries the operator's token id
	// and address (the daemon-side audits of the timer and the start path
	// carry "daemon" instead).
	pending, err := s.set.StartSwitch(changes, body.ConfirmSeconds, time.Now(),
		settings.Actor{TokenID: tok.ID, IP: clientIP(r)})
	if err != nil {
		settingsError(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"pending": pending.Redacted()})
}

// getSettingsPending answers GET /v1/settings/pending with the pending
// guarded switch or {"pending": null}. The values pass through Redact.
func (s *Server) getSettingsPending(w http.ResponseWriter, r *http.Request) {
	if s.set == nil {
		writeErr(w, http.StatusServiceUnavailable, "settings_unavailable",
			"The live configuration is not active (no settings manager attached)", "", nil)
		return
	}
	if !requireOperator(w, r) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"pending": s.set.Pending().Redacted()})
}

// confirmSettingsPending answers POST /v1/settings/pending/confirm. The
// generation comes from the request header X-Aiploy-Proxy-Generation —
// ONLY from there: it is trustworthy because Caddy overwrites the header
// on both operator sites and the in-process dispatch copies the stamped
// value. A body value could never prove that the browser came through the
// switched configuration, so it is never read.
func (s *Server) confirmSettingsPending(w http.ResponseWriter, r *http.Request) {
	if s.set == nil {
		writeErr(w, http.StatusServiceUnavailable, "settings_unavailable",
			"The live configuration is not active (no settings manager attached)", "", nil)
		return
	}
	if !requireOperator(w, r) {
		return
	}
	tok, _ := tokenFrom(r)
	generation := strings.TrimSpace(r.Header.Get("X-Aiploy-Proxy-Generation"))
	snap, err := s.set.Confirm(generation, time.Now(), settings.Actor{TokenID: tok.ID, IP: clientIP(r)})
	if err != nil {
		settingsError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"settings": snap.List(), "pending": nil})
}

// revertSettingsPending answers POST /v1/settings/pending/revert: the
// previous configuration is restored immediately (the audit row
// settings.reverted with the reason operator is written by the settings
// manager).
func (s *Server) revertSettingsPending(w http.ResponseWriter, r *http.Request) {
	if s.set == nil {
		writeErr(w, http.StatusServiceUnavailable, "settings_unavailable",
			"The live configuration is not active (no settings manager attached)", "", nil)
		return
	}
	if !requireOperator(w, r) {
		return
	}
	tok, _ := tokenFrom(r)
	if err := s.set.Revert("operator", time.Now(), settings.Actor{TokenID: tok.ID, IP: clientIP(r)}); err != nil {
		settingsError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"pending": nil})
}
