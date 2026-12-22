package api

// The settings endpoints (phase D, spec 07 §4.1): GET /v1/settings shows
// every registered setting with its layer (default, file, database,
// environment), PUT /v1/settings changes the runtime settings. Both are
// operator only. The guarded reachability settings are rejected here with
// setting_readonly — they change through the guarded switch (Pass 3).

import (
	"errors"
	"math"
	"net/http"
	"strconv"
	"strings"

	"aiploy/internal/settings"
)

// listSettings answers GET /v1/settings with every setting and its source.
func (s *Server) listSettings(w http.ResponseWriter, r *http.Request) {
	if !requireOperator(w, r) {
		return
	}
	if s.set == nil {
		writeErr(w, http.StatusServiceUnavailable, "settings_unavailable",
			"The live configuration is not active (no settings manager attached)", "", nil)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"settings": s.set.Get().List()})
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
