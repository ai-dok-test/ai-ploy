// Package settings implements the live configuration (phase D, spec 07
// §4.1): precedence AIPLOY_* environment variable > database (set over the
// API) > config file > default. The Manager holds one immutable snapshot
// that is swapped atomically; the loops and the proxy renders read it once
// per pass. Settings are changed over Set (PUT /v1/settings); a changed
// value is effective in the next pass without a restart.
package settings

import (
	"log"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"aiploy/internal/config"
	"aiploy/internal/store"
)

// Source names the layer a setting's value comes from.
type Source string

const (
	SourceDefault     Source = "default"
	SourceFile        Source = "file"
	SourceDatabase    Source = "database"
	SourceEnvironment Source = "environment"
)

// redactionPlaceholder marks a redacted secret (the password of a URL, a
// webhook URL as a whole). A submitted value that still carries it means
// "keep what is stored".
const redactionPlaceholder = "***"

// Redact masks the values that can embed credentials: a non-empty webhook
// URL (it usually carries a secret token) and the password of a URL in
// backup_repo (restic rest/S3 endpoints) and github_api_url. It is used for
// every display path (GET /v1/settings, aiployd settings show) and for the
// journal line of a change — the stored value itself stays untouched.
func Redact(key, value string) string {
	switch key {
	case "monitor_webhook_url":
		if value == "" {
			return ""
		}
		return redactionPlaceholder
	case "backup_repo", "github_api_url":
		return redactURLPassword(value)
	}
	return value
}

// redactURLPassword replaces the password of the userinfo with the
// placeholder. The restic rest endpoints are written as
// "rest:https://user:pass@host/repo" — the rest: prefix wraps a URL, so it
// is stripped and re-added. Values without a password pass unchanged. The
// replacement is done on the raw string (url.UserPassword would escape the
// placeholder).
func redactURLPassword(value string) string {
	prefix := ""
	rest := value
	if strings.HasPrefix(rest, "rest:") {
		prefix, rest = "rest:", rest[len("rest:"):]
	}
	if rest == "" {
		return value
	}
	u, err := url.Parse(rest)
	if err != nil || u.User == nil {
		return value
	}
	if _, has := u.User.Password(); !has {
		return value
	}
	// Rebuild the URL instead of replacing the raw userinfo substring: a
	// password that the stored value carries percent-encoded (or raw)
	// would not be found by a string replacement and would leak into
	// every display path. The placeholder is written literally (Go would
	// percent-encode it in userinfo), so a form round trip submits
	// exactly what GET showed.
	if u.Opaque != "" {
		u.User = url.UserPassword(u.User.Username(), redactionPlaceholder)
		return prefix + strings.Replace(u.String(), "%2A%2A%2A", redactionPlaceholder, 1)
	}
	var b strings.Builder
	b.WriteString(prefix)
	b.WriteString(u.Scheme)
	b.WriteString("://")
	b.WriteString(url.User(u.User.Username()).String())
	b.WriteString(":")
	b.WriteString(redactionPlaceholder)
	b.WriteString("@")
	b.WriteString(u.Host)
	b.WriteString(u.EscapedPath())
	if u.ForceQuery || u.RawQuery != "" {
		b.WriteString("?")
		b.WriteString(u.RawQuery)
	}
	if u.Fragment != "" {
		b.WriteString("#")
		b.WriteString(u.EscapedFragment())
	}
	return b.String()
}

// Setting is one entry of the snapshot as the API and the dashboard show
// it.
type Setting struct {
	Key      string `json:"key"`
	Value    string `json:"value"`
	Default  string `json:"default"`
	Source   Source `json:"source"`
	Writable bool   `json:"writable"`
	Group    string `json:"group"`
	// Ignored is true when the database holds a row for the key that was
	// rejected at start-up (invalid value, start-up key): the entry shows
	// the lower layer, and the next Set of this key overwrites the stale
	// row even when the effective value stays the same.
	Ignored bool `json:"ignored,omitempty"`
}

// Snapshot is the immutable effective configuration of one point in time.
// It carries the resolved config.Config (read this once per pass) and the
// settings list with their layers.
type Snapshot struct {
	cfg     config.Config
	entries []Setting
	byKey   map[string]Setting
	// ignored holds the keys whose database row was rejected (see
	// Setting.Ignored).
	ignored map[string]bool
}

// Config returns the effective configuration. A pass reads it once at its
// start and uses the copy for the whole pass.
func (s *Snapshot) Config() config.Config { return s.cfg }

// List returns the settings in the stable registry order (a copy: the
// snapshot is immutable). Values that can embed credentials are redacted.
func (s *Snapshot) List() []Setting {
	out := make([]Setting, len(s.entries))
	copy(out, s.entries)
	for i := range out {
		out[i].Value = Redact(out[i].Key, out[i].Value)
		out[i].Default = Redact(out[i].Key, out[i].Default)
	}
	return out
}

// Get returns one setting entry (the value redacted like List).
func (s *Snapshot) Get(key string) (Setting, bool) {
	e, ok := s.byKey[key]
	if ok {
		e.Value = Redact(e.Key, e.Value)
		e.Default = Redact(e.Key, e.Default)
	}
	return e, ok
}

// newSnapshot derives the settings list from the configuration, the layer
// map and the rejected database keys. Unregistered layers are ignored.
func newSnapshot(cfg config.Config, sources map[string]Source, ignored map[string]bool) *Snapshot {
	defaults := config.Defaults()
	snap := &Snapshot{cfg: cfg, byKey: map[string]Setting{}, ignored: map[string]bool{}}
	for _, sk := range config.SettingKeys() {
		value, _ := config.ReadSetting(cfg, sk.Key)
		def, _ := config.ReadSetting(defaults, sk.Key)
		source := sources[sk.Key]
		if source == "" {
			source = SourceDefault
		}
		entry := Setting{
			Key:      sk.Key,
			Value:    value,
			Default:  def,
			Source:   source,
			Writable: sk.Kind == config.KindRuntime,
			Group:    sk.Group,
			Ignored:  ignored[sk.Key],
		}
		if entry.Ignored {
			snap.ignored[sk.Key] = true
		}
		snap.entries = append(snap.entries, entry)
		snap.byKey[sk.Key] = entry
	}
	return snap
}

// Error is a typed settings error: the API writes status, code, message
// and hint into the JSON error body.
type Error struct {
	Status  int
	Code    string
	Message string
	Hint    string
}

func (e *Error) Error() string { return e.Message }

// Manager owns the current snapshot and the writer side: it builds the
// first snapshot from file, database and environment and swaps it
// atomically on Set. All state transitions run under one writer mutex so
// that a later pass (the guarded switch of the reachability settings) can
// build on the same invariants.
type Manager struct {
	mu   sync.Mutex // serializes Set (and later the guarded switch)
	snap atomic.Pointer[Snapshot]
	st   *store.Store
	keys map[string]config.SettingKey
}

// dbRow is one applicable database row.
type dbRow struct {
	key   string
	value string
}

// New builds the first snapshot: the file configuration, overridden by the
// environment, overridden by the database (in this precedence). The
// database is applied as ONE layer: a combination that is only valid
// together — the confirmed reachability switch (exposure public + acme +
// required + CIDRs) — must survive a restart. Only when the whole layer
// does not validate, keys are dropped deterministically (from the end of
// the registry order) and reported in the snapshot as ignored. An invalid
// environment value fails like a config file value would (Load
// semantics). New itself never writes.
func New(file config.File, st *store.Store, getenv func(string) string) (*Manager, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	m := &Manager{st: st, keys: map[string]config.SettingKey{}}
	for _, sk := range config.SettingKeys() {
		m.keys[sk.Key] = sk
	}

	cfg := file.Config
	// The environment layer: a variable that the lenient file-parser
	// semantics ignore must not claim the layer — the key would be
	// locked for PUT although nothing is overridden. Ignored are a
	// boolean word that is neither true nor false and an integer that
	// does not parse ("yes" for a boolean, "abc" for an interval).
	//
	// A comparison of the value before and after ApplyEnv cannot decide
	// this: the daemon passes its start-up configuration, which already
	// carries the environment (config.Load applies it), so both values
	// are always the same. The decision is therefore taken on the value
	// itself.
	sources := map[string]Source{}
	for _, sk := range config.SettingKeys() {
		value := getenv(sk.Env)
		if value == "" {
			continue
		}
		if !envValueEffective(sk.Key, value) {
			log.Printf("warn: settings: environment variable %s has no effect (value %q ignored)", sk.Env, value)
			continue
		}
		sources[sk.Key] = SourceEnvironment
	}
	config.ApplyEnv(&cfg, getenv)

	rows, err := st.SettingsAll()
	if err != nil {
		return nil, err
	}
	// The database layer: only keys the environment does not override and
	// no start-up keys (Set refuses those; a hand-written row must not
	// diverge from the copy the daemon actually uses).
	var applicable []dbRow
	var dropped []string
	for _, sk := range config.SettingKeys() {
		if sources[sk.Key] == SourceEnvironment {
			continue
		}
		value, ok := rows[sk.Key]
		if !ok {
			continue
		}
		if sk.Kind == config.KindStartup {
			log.Printf("warn: settings: ignoring database row for start-up key %s", sk.Key)
			dropped = append(dropped, sk.Key)
			continue
		}
		// A row that does not even parse can never be part of a valid
		// layer: dropped immediately (reported once below, with all
		// dropped keys). The probe must not touch the base configuration.
		probe := cfg
		if err := config.ApplySetting(&probe, sk.Key, value); err != nil {
			dropped = append(dropped, sk.Key)
			continue
		}
		applicable = append(applicable, dbRow{key: sk.Key, value: value})
	}
	// Apply the remaining rows to one trial configuration. While the whole
	// layer is invalid, drop keys deterministically from the end of the
	// registry order until the rest validates; when no single removal
	// helps, the whole layer goes (the lower layer stays effective).
	for {
		trial, ok := applyDBRows(cfg, applicable)
		if ok {
			cfg = trial
			break
		}
		removed := -1
		for i := len(applicable) - 1; i >= 0; i-- {
			without := append(append([]dbRow{}, applicable[:i]...), applicable[i+1:]...)
			if _, ok := applyDBRows(cfg, without); ok {
				removed = i
				break
			}
		}
		if removed < 0 {
			// No single removal helps: the whole layer is dropped.
			for _, r := range applicable {
				dropped = append(dropped, r.key)
			}
			applicable = nil
			break
		}
		dropped = append(dropped, applicable[removed].key)
		applicable = append(applicable[:removed], applicable[removed+1:]...)
	}
	for _, r := range applicable {
		sources[r.key] = SourceDatabase
	}
	if len(dropped) > 0 {
		sort.Strings(dropped)
		log.Printf("warn: settings: ignoring database row(s): %s", strings.Join(dropped, ", "))
	}
	var dbKeys []string
	for _, sk := range config.SettingKeys() {
		if sources[sk.Key] == SourceDatabase {
			dbKeys = append(dbKeys, sk.Key)
		}
	}
	if len(dbKeys) > 0 {
		log.Printf("settings: database overrides: %s", strings.Join(dbKeys, ", "))
	}
	// The file layer: every registered key the file contains and that the
	// environment and the database do not override.
	for _, sk := range config.SettingKeys() {
		if sources[sk.Key] != "" {
			continue
		}
		if file.Present[sk.Key] {
			sources[sk.Key] = SourceFile
		}
	}

	config.Normalize(&cfg)
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	ignored := map[string]bool{}
	for _, key := range dropped {
		ignored[key] = true
	}
	m.snap.Store(newSnapshot(cfg, sources, ignored))
	return m, nil
}

// applyDBRows applies the rows to base in one go and reports whether the
// result is a valid configuration.
func applyDBRows(base config.Config, rows []dbRow) (config.Config, bool) {
	trial := base
	for _, r := range rows {
		if err := config.ApplySetting(&trial, r.key, r.value); err != nil {
			return trial, false
		}
	}
	config.Normalize(&trial)
	if err := trial.Validate(); err != nil {
		return trial, false
	}
	return trial, true
}

// envValueEffective reports whether an environment value has an effect at
// all: the lenient file-parser semantics ignore a boolean word that is
// neither true nor false and an integer that does not parse. Such a
// variable must not claim the environment layer. Keys that are neither
// boolean nor integer take the value as it is (always effective).
func envValueEffective(key, value string) bool {
	switch key {
	case "monitor_auto_rollback", "allow_local_repos", "egress_allow_private":
		switch strings.TrimSpace(value) {
		case "true", "false":
			return true
		}
		return false
	case "mtls_cert_ttl_hours", "monitor_interval_sec", "monitor_fail_threshold",
		"volume_check_interval_sec", "reconcile_interval_sec", "port_refresh_interval_sec",
		"metrics_interval_sec":
		_, err := strconv.Atoi(strings.TrimSpace(value))
		return err == nil
	}
	return true
}

// Get returns the current snapshot. Atomic: a pass holds one consistent
// view even while Set swaps in the next one.
func (m *Manager) Get() *Snapshot { return m.snap.Load() }

// Set applies the changes all-or-nothing: every entry is validated first
// (unknown key, read-only kind, environment override, strict value rules),
// then the whole resulting configuration is normalized and validated,
// then the rows are written and the snapshot is swapped. It returns the
// new snapshot and the keys whose value really changed — a key with an
// ignored (rejected) database row counts as changed whenever a value is
// submitted for it, even when the effective value stays the same: the
// stale row is overwritten and the ignored flag disappears.
func (m *Manager) Set(changes map[string]string) (*Snapshot, []string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	cur := m.snap.Load()
	if cur == nil {
		return nil, nil, &Error{Status: 500, Code: "internal", Message: "settings manager is not initialized"}
	}
	keys := make([]string, 0, len(changes))
	for k := range changes {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	next := cur.Config()
	values := map[string]string{}
	for _, key := range keys {
		if _, known := m.keys[key]; !known {
			return nil, nil, &Error{Status: 400, Code: "invalid_setting",
				Message: "unknown setting: " + key,
				Hint:    "GET /v1/settings lists the registered settings"}
		}
		sk := m.keys[key]
		switch sk.Kind {
		case config.KindStartup:
			return nil, nil, &Error{Status: 403, Code: "setting_readonly",
				Message: key + " is a start-up setting and read-only (it is read once at daemon start)",
				Hint:    "change it in the config file and restart"}
		case config.KindGuarded:
			return nil, nil, &Error{Status: 403, Code: "setting_readonly",
				Message: key + " changes the reachability of every site and is read-only here",
				Hint:    "reachability settings change through PUT /v1/settings/proxy (guarded switch)"}
		}
		entry, _ := cur.Get(key)
		if entry.Source == SourceEnvironment {
			return nil, nil, &Error{Status: 409, Code: "setting_overridden",
				Message: key + " is overridden by the environment variable " + sk.Env,
				Hint:    "remove the environment variable to make the setting changeable here"}
		}
		// A submitted redaction placeholder means "keep what is stored":
		// a form round trip (GET shows ***, PUT sends it back) must not
		// overwrite a secret with the placeholder. An empty webhook URL
		// clears it as usual.
		value := changes[key]
		resolved, invalid := resolveRedactedValue(cur.Config(), key, value)
		if invalid {
			return nil, nil, &Error{Status: 400, Code: "invalid_setting",
				Message: key + ": the redaction placeholder *** is only accepted as the whole value exactly as shown by GET /v1/settings, or as the password of a URL",
				Hint:    "submit the value exactly as displayed, or with the stored password spliced in"}
		}
		value = resolved
		if err := config.ApplySetting(&next, key, value); err != nil {
			return nil, nil, &Error{Status: 400, Code: "invalid_setting",
				Message: key + ": " + err.Error()}
		}
		values[key] = value
	}

	// The whole resulting configuration must stay valid: cross-key rules
	// (quotas, enums, loopback listeners) are checked here again.
	config.Normalize(&next)
	if err := next.Validate(); err != nil {
		return nil, nil, &Error{Status: 400, Code: "invalid_setting",
			Message: "the resulting configuration is invalid: " + err.Error()}
	}

	changed := make([]string, 0, len(keys))
	rows := map[string]string{}
	for _, key := range keys {
		oldValue, _ := config.ReadSetting(cur.Config(), key)
		newValue, _ := config.ReadSetting(next, key)
		entry, _ := cur.Get(key)
		if newValue == oldValue && !entry.Ignored {
			continue
		}
		changed = append(changed, key)
		// The canonical value is stored (not the raw submission: " 30 ",
		// "+30", "030" normalize to "30").
		rows[key] = newValue
	}
	if len(rows) > 0 {
		if err := m.st.SetSettings(rows); err != nil {
			return nil, nil, &Error{Status: 500, Code: "internal",
				Message: "writing the settings failed: " + err.Error()}
		}
	}

	// The changed keys come from the database from now on; a stale row
	// that was overwritten is no longer ignored.
	sources := map[string]Source{}
	for _, entry := range cur.List() {
		sources[entry.Key] = entry.Source
	}
	ignored := map[string]bool{}
	for key := range cur.ignored {
		ignored[key] = true
	}
	for _, key := range changed {
		sources[key] = SourceDatabase
		delete(ignored, key)
	}
	snap := newSnapshot(next, sources, ignored)
	m.snap.Store(snap)
	for _, key := range changed {
		// The audit carries the key names only; the journal carries the
		// values so an operator can follow a change — with the values
		// that can embed credentials redacted.
		value, _ := config.ReadSetting(next, key)
		log.Printf("settings changed: %s=%s", key, Redact(key, value))
	}
	return snap, changed, nil
}

// resolveRedactedValue resolves a submitted value that still carries the
// redaction placeholder (a form round trip: GET shows ***, PUT sends it
// back):
//
//   - exactly the shown (redacted) stored value: keep the stored value;
//   - a URL whose password is the placeholder but which differs elsewhere
//     (e.g. a changed host): splice the stored password into the submitted
//     URL, so the change takes effect and the secret is kept;
//   - the placeholder anywhere else, or a stored value without a password
//     to splice: invalid (the caller answers 400 and changes nothing).
//
// The webhook URL is redacted as a whole: only the exact placeholder
// keeps the stored value (an empty value clears it, as usual).
func resolveRedactedValue(cfg config.Config, key, value string) (string, bool) {
	raw, _ := config.ReadSetting(cfg, key)
	switch key {
	case "monitor_webhook_url":
		if value == redactionPlaceholder {
			return raw, false
		}
	case "backup_repo", "github_api_url":
		if value == Redact(key, raw) {
			return raw, false
		}
		if hasPasswordPlaceholder(value) {
			if spliced, ok := spliceURLPassword(raw, value); ok {
				return spliced, false
			}
			return value, true
		}
		if strings.Contains(value, redactionPlaceholder) {
			return value, true
		}
	}
	return value, false
}

// spliceURLPassword puts the password of the stored URL into the submitted
// one (which carries the placeholder as its password) and returns the
// result. The restic "rest:" prefix of either value is preserved. ok is
// false when the stored value has no password or either value does not
// parse as a URL with userinfo.
func spliceURLPassword(stored, submitted string) (string, bool) {
	storedPW, ok := urlPassword(stored)
	if !ok {
		return "", false
	}
	prefix := ""
	rest := submitted
	if strings.HasPrefix(rest, "rest:") {
		prefix, rest = "rest:", rest[len("rest:"):]
	}
	u, err := url.Parse(rest)
	if err != nil || u.User == nil {
		return "", false
	}
	if pw, has := u.User.Password(); !has || pw != redactionPlaceholder {
		return "", false
	}
	u.User = url.UserPassword(u.User.Username(), storedPW)
	return prefix + u.String(), true
}

// urlPassword returns the password of a (possibly rest:-prefixed) URL
// value.
func urlPassword(value string) (string, bool) {
	u, err := url.Parse(strings.TrimPrefix(value, "rest:"))
	if err != nil || u.User == nil {
		return "", false
	}
	return u.User.Password()
}

// hasPasswordPlaceholder reports whether a URL value carries the redaction
// placeholder as its password (same rest: handling as redactURLPassword).
func hasPasswordPlaceholder(value string) bool {
	pw, ok := urlPassword(value)
	return ok && pw == redactionPlaceholder
}
