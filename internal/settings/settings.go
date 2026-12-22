// Package settings implements the live configuration (phase D, spec 07
// §4.1): precedence AIPLOY_* environment variable > database (set over the
// API) > config file > default. The Manager holds one immutable snapshot
// that is swapped atomically; the loops and the proxy renders read it once
// per pass. Settings are changed over Set (PUT /v1/settings); a changed
// value is effective in the next pass without a restart.
package settings

import (
	"log"
	"os"
	"sort"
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

// Setting is one entry of the snapshot as the API and the dashboard show
// it.
type Setting struct {
	Key      string `json:"key"`
	Value    string `json:"value"`
	Default  string `json:"default"`
	Source   Source `json:"source"`
	Writable bool   `json:"writable"`
	Group    string `json:"group"`
}

// Snapshot is the immutable effective configuration of one point in time.
// It carries the resolved config.Config (read this once per pass) and the
// settings list with their layers.
type Snapshot struct {
	cfg     config.Config
	entries []Setting
	byKey   map[string]Setting
}

// Config returns the effective configuration. A pass reads it once at its
// start and uses the copy for the whole pass.
func (s *Snapshot) Config() config.Config { return s.cfg }

// List returns the settings in the stable registry order (a copy: the
// snapshot is immutable).
func (s *Snapshot) List() []Setting {
	out := make([]Setting, len(s.entries))
	copy(out, s.entries)
	return out
}

// Get returns one setting entry.
func (s *Snapshot) Get(key string) (Setting, bool) {
	e, ok := s.byKey[key]
	return e, ok
}

// newSnapshot derives the settings list from the configuration and the
// layer map. Unregistered layers are ignored.
func newSnapshot(cfg config.Config, sources map[string]Source) *Snapshot {
	defaults := config.Defaults()
	snap := &Snapshot{cfg: cfg, byKey: map[string]Setting{}}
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

// New builds the first snapshot: the file configuration, overridden by the
// environment, overridden by the database (per key, in this precedence).
// The result is normalized and validated — an invalid environment value
// fails like a config file value would (Load semantics); a database value
// that no longer validates is skipped with one warning line and the lower
// layer stays effective.
func New(file config.File, st *store.Store, getenv func(string) string) (*Manager, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	m := &Manager{st: st, keys: map[string]config.SettingKey{}}
	for _, sk := range config.SettingKeys() {
		m.keys[sk.Key] = sk
	}

	cfg := file.Config
	sources := map[string]Source{}
	for _, sk := range config.SettingKeys() {
		if getenv(sk.Env) != "" {
			// The environment layer wins over the database below.
			sources[sk.Key] = SourceEnvironment
		}
	}
	config.ApplyEnv(&cfg, getenv)

	rows, err := st.SettingsAll()
	if err != nil {
		return nil, err
	}
	// Database layer: only keys the environment does not override. Each
	// key is validated against the whole configuration (the value may
	// have been written by an older binary or by hand): a value that does
	// not produce a valid configuration is skipped, the lower layer stays
	// effective.
	var dbKeys []string
	for _, sk := range config.SettingKeys() {
		if sources[sk.Key] == SourceEnvironment {
			continue
		}
		value, ok := rows[sk.Key]
		if !ok {
			continue
		}
		trial := cfg
		if err := config.ApplySetting(&trial, sk.Key, value); err != nil {
			log.Printf("warn: settings: ignoring database value for %s: %v", sk.Key, err)
			continue
		}
		config.Normalize(&trial)
		if err := trial.Validate(); err != nil {
			log.Printf("warn: settings: ignoring database value for %s: %v", sk.Key, err)
			continue
		}
		cfg = trial
		sources[sk.Key] = SourceDatabase
		dbKeys = append(dbKeys, sk.Key)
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
	m.snap.Store(newSnapshot(cfg, sources))
	return m, nil
}

// Get returns the current snapshot. Atomic: a pass holds one consistent
// view even while Set swaps in the next one.
func (m *Manager) Get() *Snapshot { return m.snap.Load() }

// Set applies the changes all-or-nothing: every entry is validated first
// (unknown key, read-only kind, environment override, strict value rules),
// then the whole resulting configuration is normalized and validated,
// then the rows are written and the snapshot is swapped. It returns the
// new snapshot and the keys whose value really changed.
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
		if err := config.ApplySetting(&next, key, changes[key]); err != nil {
			return nil, nil, &Error{Status: 400, Code: "invalid_setting",
				Message: key + ": " + err.Error()}
		}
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
		if newValue == oldValue {
			continue
		}
		changed = append(changed, key)
		rows[key] = changes[key]
	}
	if len(rows) > 0 {
		if err := m.st.SetSettings(rows); err != nil {
			return nil, nil, &Error{Status: 500, Code: "internal",
				Message: "writing the settings failed: " + err.Error()}
		}
	}

	// The changed keys come from the database from now on.
	sources := map[string]Source{}
	for _, entry := range cur.List() {
		sources[entry.Key] = entry.Source
	}
	for _, key := range changed {
		sources[key] = SourceDatabase
	}
	snap := newSnapshot(next, sources)
	m.snap.Store(snap)
	for _, key := range changed {
		// The audit carries the key names only; the journal carries the
		// values so an operator can follow a change — except the webhook
		// URL: such URLs usually embed a secret token.
		value, _ := config.ReadSetting(next, key)
		if key == "monitor_webhook_url" {
			value = "<changed>"
		}
		log.Printf("settings changed: %s=%s", key, value)
	}
	return snap, changed, nil
}
