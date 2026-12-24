// Package settings implements the live configuration (phase D, spec 07
// §4.1): precedence AIPLOY_* environment variable > database (set over the
// API) > config file > default. The Manager holds one immutable snapshot
// that is swapped atomically; the loops and the proxy renders read it once
// per pass. Settings are changed over Set (PUT /v1/settings); a changed
// value is effective in the next pass without a restart.
package settings

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"aiploy/internal/config"
	"aiploy/internal/proxy"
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
// backup_repo (every restic backend: rest:, sftp:, s3:, …) and
// github_api_url. It is used for every display path (GET /v1/settings,
// aiployd settings show) and for the journal line of a change — the stored
// value itself stays untouched.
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
// placeholder.
//
// The repository URL (backup_repo) comes in four shapes:
//
//   - the authority form: "https://user:pass@host/repo";
//   - the restic host form: "sftp:user:pass@host:/srv/restic";
//   - the rest: backend of restic wraps a URL:
//     "rest:https://user:pass@host/repo";
//   - the S3 backend wraps a URL as well:
//     "s3:https://key:secret@host/bucket".
//
// A value without a password passes unchanged. The replacement is done on
// the raw string (url.UserPassword would escape the placeholder): a
// password that the stored value carries percent-encoded (or raw) would
// not be found by a string replacement and would leak into every display
// path. The placeholder is written literally (Go would percent-encode it
// in a userinfo), so a form round trip submits exactly what GET showed.
func redactURLPassword(value string) string {
	return redactRepoURL(value)
}

// redactRepoURL masks the password of the userinfo of a repository URL.
// It never fails: a value it does not understand passes unchanged (and no
// error message ever carries the value itself).
func redactRepoURL(value string) string {
	scheme, rest, ok := splitRepoURL(value)
	if !ok {
		return value // no scheme: a local path
	}
	switch {
	case strings.HasPrefix(rest, "//"):
		// The authority form: scheme://[user[:password]@]host[/path]
		return scheme + ":" + maskUserinfo(rest)
	case strings.Contains(rest, "://"):
		// A wrapped URL: rest:https://…, s3:https://…
		return scheme + ":" + redactRepoURL(rest)
	default:
		// The restic host form: scheme:[user[:password]@]host[:port][/path]
		if masked := maskUserinfo(rest); masked != rest {
			return scheme + ":" + masked
		}
		return value
	}
}

// maskUserinfo masks the password of the userinfo of a URL part and
// returns the masked part. The part is "[//][user[:password]@]host
// [/path][?query][#fragment]" — the authority of a URL or the host part of
// a restic URL. The part passes unchanged when it carries no userinfo
// with a password.
func maskUserinfo(value string) string {
	start := 0
	if strings.HasPrefix(value, "//") {
		start = 2
	}
	authority, tail := splitAuthority(value[start:])
	at := strings.LastIndex(authority, "@")
	if at < 0 {
		return value
	}
	userinfo, host := authority[:at], authority[at+1:]
	colon := strings.Index(userinfo, ":")
	if colon < 0 {
		return value // a user without a password
	}
	return value[:start] + userinfo[:colon+1] + redactionPlaceholder + "@" + host + tail
}

// splitAuthority splits the authority of a URL from the rest of it (the
// path, the query and the fragment).
func splitAuthority(value string) (authority, tail string) {
	if i := strings.IndexAny(value, "/?#"); i >= 0 {
		return value[:i], value[i:]
	}
	return value, ""
}

// splitRepoURL splits a repository URL into its scheme and the rest of the
// URL. ok is false when the value carries no scheme (a local path).
func splitRepoURL(value string) (scheme, rest string, ok bool) {
	i := strings.Index(value, ":")
	if i <= 0 {
		return "", value, false
	}
	if !isScheme(value[:i]) {
		return "", value, false
	}
	return value[:i], value[i+1:], true
}

// isScheme reports whether s is a URL scheme (RFC 3986: a letter followed
// by letters, digits, "+", "-" or ".").
func isScheme(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z':
		case c >= '0' && c <= '9', c == '+', c == '-', c == '.':
			if i == 0 {
				return false
			}
		default:
			return false
		}
	}
	return true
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
// atomically on Set. All state transitions run under one writer mutex.
//
// The guarded switch (phase D, spec 07 §4.1.2) adds a second mutex: the
// switch mutex serializes every proxy render+load (snapshot → render →
// /load → persist). The switch, the confirm, the revert, the revert timer
// and the proxy reloads of the deploy manager (which delegate to
// ReloadProxyFromStore/ReloadProxyCfgFromStore) all pass through it, so no
// stale render can be loaded after a revert and no route refresh can write
// the Caddyfile while a switch is pending.
type Manager struct {
	mu   sync.Mutex // serializes Set (and later the guarded switch)
	snap atomic.Pointer[Snapshot]
	st   *store.Store
	keys map[string]config.SettingKey

	// switchMu is the loader mutex (see the type comment). pending is the
	// published state of the guarded switch — only non-nil after a
	// successful LoadOnly, nil after confirm, revert and on start.
	switchMu  sync.Mutex
	pending   *pendingState
	timerStop func()
	// timerStart arms the revert timer (time.AfterFunc by default). The
	// tests replace it with a manual trigger so the deadline is reached
	// deterministically (a fake clock).
	timerStart func(d time.Duration, fn func()) func()
}

// guardedKeys are the keys the guarded switch may change (spec 07
// §4.1.2); every other key is read-only here.
var guardedKeys = map[string]bool{
	"tls_mode":          true,
	"exposure":          true,
	"acme_email":        true,
	"mtls_mode":         true,
	"mtls_enroll_cidrs": true,
}

// pendingState is the in-memory state of a pending switch (published only
// after the pending render was loaded successfully).
type pendingState struct {
	gen          string
	changes      map[string]string // changed key -> new value
	previous     map[string]store.PreviousValue
	confirmUntil time.Time
	createdAt    time.Time
}

// Pending is the guarded switch as the API and the dashboard show it. It
// carries no secret: the guarded keys are shown as they are stored, but
// the display path runs the values through Redact anyway (see Redacted).
type Pending struct {
	Generation   string                         `json:"generation"`
	Changes      map[string]string              `json:"changes"`
	Previous     map[string]store.PreviousValue `json:"previous"`
	ConfirmUntil string                         `json:"confirm_until"`
	CreatedAt    string                         `json:"created_at"`
}

// Actor is the audit attribution of a switch operation: the token id and
// the address of the operator who started/confirmed/reverted it. The zero
// value is the daemon (the revert timer, the discard at start) — its rows
// carry no token id and the IP "daemon".
type Actor struct {
	TokenID string
	IP      string
}

// actorOf resolves the optional actor argument: empty means daemon.
func actorOf(actor []Actor) Actor {
	if len(actor) > 0 {
		return actor[0]
	}
	return Actor{}
}

// actorIP maps the audit IP of an actor: the daemon carries the literal
// "daemon", an operator carries the address Caddy stamped (X-Real-IP).
func actorIP(act Actor) string {
	if act.IP == "" {
		return "daemon"
	}
	return act.IP
}

// Redacted returns the pending object for display: every value passes
// through Redact. The guarded keys carry no credentials today; the rule is
// applied anyway so a future key cannot leak through a display path.
func (p *Pending) Redacted() map[string]any {
	if p == nil {
		return nil
	}
	changes := make(map[string]string, len(p.Changes))
	for k, v := range p.Changes {
		changes[k] = Redact(k, v)
	}
	previous := make(map[string]store.PreviousValue, len(p.Previous))
	for k, v := range p.Previous {
		v.Value = Redact(k, v.Value)
		previous[k] = v
	}
	return map[string]any{
		"generation":    p.Generation,
		"changes":       changes,
		"previous":      previous,
		"confirm_until": p.ConfirmUntil,
		"created_at":    p.CreatedAt,
	}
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
// semantics). New itself never writes. It NEVER adopts a pending guarded
// switch: settings_pending is not read here, the in-memory switch state
// starts empty and a leftover row is handled by DiscardPendingAtStart.
func New(file config.File, st *store.Store, getenv func(string) string) (*Manager, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	m := &Manager{st: st, keys: map[string]config.SettingKey{}}
	m.timerStart = defaultTimerStart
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
				Message: key + ": " + redactErrorValue(key, value, err.Error())}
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

// redactErrorValue replaces the raw value in a validation message with the
// redacted form: the config layer quotes the value itself (a backup_repo
// with a password must not reach the API answer or the journal through an
// error message).
func redactErrorValue(key, value, message string) string {
	if value == "" {
		return message
	}
	redacted := Redact(key, value)
	if redacted == value {
		return message
	}
	return strings.ReplaceAll(message, value, redacted)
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
// result. Every repository URL form is supported (the authority form and
// the restic host form). The restic "rest:" prefix of either value is
// preserved. ok is false when the stored value has no password or the
// submitted value does not carry the placeholder as its password.
func spliceURLPassword(stored, submitted string) (string, bool) {
	storedPW, ok := rawUserPassword(stored)
	if !ok {
		return "", false
	}
	start, end, ok := passwordSpan(submitted)
	if !ok {
		return "", false
	}
	if submitted[start:end] != redactionPlaceholder {
		return "", false
	}
	return submitted[:start] + storedPW + submitted[end:], true
}

// urlPassword returns the password of a (possibly rest:-prefixed) URL
// value. ok is false when the value carries no password.
func urlPassword(value string) (string, bool) {
	raw, ok := rawUserPassword(value)
	if !ok {
		return "", false
	}
	pw, err := url.PathUnescape(raw)
	if err != nil {
		// An invalid escape: the raw password is what it is.
		return raw, true
	}
	return pw, true
}

// rawUserPassword returns the password of a repository URL in its raw
// (still percent-encoded) form. ok is false when the value carries no
// password.
func rawUserPassword(value string) (string, bool) {
	userinfo, ok := repoUserinfo(value)
	if !ok {
		return "", false
	}
	colon := strings.Index(userinfo, ":")
	if colon < 0 {
		return "", false // a user without a password
	}
	return userinfo[colon+1:], true
}

// repoUserinfo returns the raw userinfo (user[:password]) of a repository
// URL. ok is false when the value carries no userinfo.
func repoUserinfo(value string) (string, bool) {
	start, end, ok := userinfoSpan(value)
	if !ok {
		return "", false
	}
	return value[start:end], true
}

// userinfoSpan returns the offsets of the userinfo of a repository URL
// inside the value. ok is false when the value carries no userinfo.
func userinfoSpan(value string) (start, end int, ok bool) {
	scheme, rest, ok := splitRepoURL(value)
	if !ok {
		return 0, 0, false
	}
	base := len(scheme) + 1
	switch {
	case strings.HasPrefix(rest, "//"):
		authority, _ := splitAuthority(rest[2:])
		at := strings.LastIndex(authority, "@")
		if at < 0 {
			return 0, 0, false
		}
		return base + 2, base + 2 + at, true
	case strings.Contains(rest, "://"):
		// A wrapped URL: the offsets are relative to the wrapped value.
		s, e, ok := userinfoSpan(rest)
		if !ok {
			return 0, 0, false
		}
		return base + s, base + e, true
	default:
		authority, _ := splitAuthority(rest)
		at := strings.LastIndex(authority, "@")
		if at < 0 {
			return 0, 0, false
		}
		return base, base + at, true
	}
}

// passwordSpan returns the offsets of the raw password of a repository URL
// inside the value. ok is false when the value carries no password.
func passwordSpan(value string) (start, end int, ok bool) {
	start, end, ok = userinfoSpan(value)
	if !ok {
		return 0, 0, false
	}
	colon := strings.Index(value[start:end], ":")
	if colon < 0 {
		return 0, 0, false
	}
	return start + colon + 1, end, true
}

// hasPasswordPlaceholder reports whether a URL value carries the redaction
// placeholder as its password (every repository URL form).
func hasPasswordPlaceholder(value string) bool {
	pw, ok := rawUserPassword(value)
	return ok && pw == redactionPlaceholder
}

// defaultTimerStart arms the revert timer with time.AfterFunc; the returned
// function stops it.
func defaultTimerStart(d time.Duration, fn func()) func() {
	t := time.AfterFunc(d, fn)
	return func() { t.Stop() }
}

// pendingCopyLocked returns the published pending state as a display
// object (a copy: the state itself stays immutable). The caller holds the
// switch mutex.
func (m *Manager) pendingCopyLocked() *Pending {
	if m.pending == nil {
		return nil
	}
	p := m.pending
	out := &Pending{
		Generation:   p.gen,
		Changes:      map[string]string{},
		Previous:     map[string]store.PreviousValue{},
		ConfirmUntil: p.confirmUntil.UTC().Format(time.RFC3339),
		CreatedAt:    p.createdAt.UTC().Format(time.RFC3339),
	}
	for k, v := range p.changes {
		out.Changes[k] = v
	}
	for k, v := range p.previous {
		out.Previous[k] = v
	}
	return out
}

// Pending returns the pending guarded switch or nil. The values are shown
// as they are stored; display paths run them through Redacted.
func (m *Manager) Pending() *Pending {
	m.switchMu.Lock()
	defer m.switchMu.Unlock()
	return m.pendingCopyLocked()
}

// overlayLocked applies the pending changes of the guarded keys to base
// (the caller's copy is mutated). The overlay is a RENDER-ONLY overlay:
// Get() keeps returning the confirmed configuration, so handlers and loops
// act on the confirmed values until the confirmation. The values were
// validated when the switch started; ApplySetting cannot fail here — a
// failure is logged and the confirmed value stays.
func (m *Manager) overlayLocked(base config.Config) (config.Config, string, bool) {
	if m.pending == nil {
		return base, "", false
	}
	cfg := base
	for _, k := range sortedSettingKeys(m.pending.changes) {
		if err := config.ApplySetting(&cfg, k, m.pending.changes[k]); err != nil {
			// The overlay was validated at start; this can only happen when
			// the binary changed the parser. Fail towards the confirmed
			// value instead of rendering a broken configuration.
			log.Printf("warn: settings: applying the pending overlay for %s failed: %v", k, err)
		}
	}
	config.Normalize(&cfg)
	return cfg, m.pending.gen, true
}

// proxySnapshotLocked returns the render snapshot: the confirmed
// configuration plus the pending overlay, the generation to stamp (empty
// without a pending switch) and whether a switch is pending. The caller
// holds the switch mutex.
func (m *Manager) proxySnapshotLocked() (config.Config, string, bool) {
	return m.overlayLocked(m.snap.Load().Config())
}

// ProxySnapshot returns the configuration the proxy renders read: the
// confirmed configuration plus the pending overlay when a guarded switch
// is pending, the generation to stamp (empty without one) and whether a
// switch is pending. It takes the switch mutex; a caller that already
// holds it uses proxySnapshotLocked.
// prepareRootDER keeps the DER copy of the platform root current before
// every render (ca.<domain>/root.cer, the form the device key stores
// install). A failure is logged: the PEM form keeps working, the next
// render retries.
func prepareRootDER(cfg config.Config) {
	if err := proxy.EnsureRootDER(cfg.CADir); err != nil {
		log.Printf("warn: root.cer (DER form of the platform root) could not be written in %s: %v", cfg.CADir, err)
	}
}

func (m *Manager) ProxySnapshot() (config.Config, string, bool) {
	m.switchMu.Lock()
	defer m.switchMu.Unlock()
	return m.proxySnapshotLocked()
}

// loadRenderedLocked renders cfg with the given generation marker and
// loads it into Caddy. persist selects proxy.Reload (load + persist — the
// confirmed and the reverted renders) over proxy.LoadOnly (the pending
// render, never persisted). The caller holds the switch mutex, so render
// and load cannot interleave with a concurrent switch, confirm, revert or
// route refresh.
func (m *Manager) loadRenderedLocked(cfg config.Config, generation string, persist bool) error {
	routes, err := proxy.RoutesFromStore(cfg, m.st)
	if err != nil {
		return err
	}
	content := proxy.RenderGeneration(cfg, routes, generation)
	if persist {
		return proxy.Reload(cfg, content)
	}
	return proxy.LoadOnly(cfg, content)
}

// ReloadProxyFromStore is the loader path of deploy.Manager.ReloadProxy:
// with a pending switch the render comes from ProxySnapshot and is loaded
// WITHOUT persisting (a route refresh inside the window must not put the
// switched configuration on disk); without one the confirmed configuration
// is loaded and persisted as before. The whole operation runs under the
// switch mutex.
func (m *Manager) ReloadProxyFromStore(st *store.Store) error {
	m.switchMu.Lock()
	defer m.switchMu.Unlock()
	cfg, generation, pending := m.proxySnapshotLocked()
	prepareRootDER(cfg)
	routes, err := proxy.RoutesFromStore(cfg, st)
	if err != nil {
		return err
	}
	content := proxy.RenderGeneration(cfg, routes, generation)
	if pending {
		return proxy.LoadOnly(cfg, content)
	}
	return proxy.Reload(cfg, content)
}

// ReloadProxyCfgFromStore is the loader path of deploy.Manager
// .ReloadProxyCfg (the blue-green switch). It IGNORES the caller's
// snapshot for the reachability keys and renders from the CURRENT
// confirmed snapshot plus the overlay: the caller read its snapshot before
// the route switch started, and a reachability switch confirmed in
// between must not be undone by a later reload — loading (and persisting!)
// the stale caller snapshot would run the pre-switch configuration and,
// with mtls_mode: required confirmed, make the next daemon start fail the
// verification. The returned configuration is the one that was rendered:
// the caller verifies the route against exactly it. The whole operation
// runs under the switch mutex.
func (m *Manager) ReloadProxyCfgFromStore(st *store.Store) (config.Config, error) {
	m.switchMu.Lock()
	defer m.switchMu.Unlock()
	cfg, generation, pending := m.proxySnapshotLocked()
	prepareRootDER(cfg)
	routes, err := proxy.RoutesFromStore(cfg, st)
	if err != nil {
		return cfg, err
	}
	content := proxy.RenderGeneration(cfg, routes, generation)
	if pending {
		return cfg, proxy.LoadOnly(cfg, content)
	}
	return cfg, proxy.Reload(cfg, content)
}

// sortedSettingKeys returns the keys in the stable registry order.
func sortedSettingKeys(values map[string]string) []string {
	keys := make([]string, 0, len(values))
	for k := range values {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// randomGeneration returns the generation marker of a pending switch: 16
// random bytes hex.
func randomGeneration() (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

// StartSwitch starts a guarded switch of the reachability settings (spec
// 07 §4.1.2): validate the resulting combination, write the pending row,
// render the pending configuration and load it into Caddy WITHOUT
// persisting, publish the overlay and arm the revert timer. A rejected
// load deletes the row again and answers 502 proxy_reload_failed — nothing
// changed. The whole operation runs under the switch mutex.
func (m *Manager) StartSwitch(changes map[string]string, confirmSeconds int, now time.Time, actor ...Actor) (*Pending, error) {
	m.switchMu.Lock()
	defer m.switchMu.Unlock()
	cur := m.snap.Load()
	if cur == nil {
		return nil, &Error{Status: 500, Code: "internal", Message: "settings manager is not initialized"}
	}
	if m.pending != nil {
		return nil, &Error{Status: 409, Code: "pending_settings",
			Message: "a guarded switch is already pending (confirm or revert it first)",
			Hint:    "GET /v1/settings/pending shows the pending switch"}
	}
	if confirmSeconds == 0 {
		confirmSeconds = 180
	}
	if confirmSeconds < 30 || confirmSeconds > 600 {
		return nil, &Error{Status: 400, Code: "invalid_request",
			Message: fmt.Sprintf("confirm_seconds must be between 30 and 600, got %d", confirmSeconds)}
	}
	if len(changes) == 0 {
		return nil, &Error{Status: 400, Code: "invalid_request",
			Message: "no settings submitted", Hint: "the guarded switch changes tls_mode, exposure, acme_email, mtls_mode and mtls_enroll_cidrs"}
	}

	keys := sortedSettingKeys(changes)
	next := cur.Config()
	for _, key := range keys {
		if !guardedKeys[key] {
			return nil, &Error{Status: 403, Code: "setting_readonly",
				Message: key + " is not a reachability setting and is read-only here",
				Hint:    "the guarded switch changes only tls_mode, exposure, acme_email, mtls_mode and mtls_enroll_cidrs; runtime settings change over PUT /v1/settings"}
		}
		sk := m.keys[key]
		if entry, _ := cur.Get(key); entry.Source == SourceEnvironment {
			return nil, &Error{Status: 409, Code: "setting_overridden",
				Message: key + " is overridden by the environment variable " + sk.Env,
				Hint:    "remove the environment variable to make the setting changeable here"}
		}
		if err := config.ApplySetting(&next, key, changes[key]); err != nil {
			return nil, &Error{Status: 400, Code: "invalid_setting",
				Message: key + ": " + err.Error()}
		}
	}

	// The whole resulting configuration must stay valid: the guarded
	// combination rules (exposure public requires acme + required + CIDRs,
	// acme requires an email) are checked here by config.Validate.
	config.Normalize(&next)
	if err := next.Validate(); err != nil {
		return nil, &Error{Status: 400, Code: "invalid_setting",
			Message: "the resulting configuration is invalid: " + err.Error()}
	}

	// Only the keys whose value really changes are part of the switch: a
	// switch that changes nothing would still render and load a
	// configuration and start a confirmation window for nothing.
	values := map[string]string{}
	for _, key := range keys {
		oldValue, _ := config.ReadSetting(cur.Config(), key)
		newValue, _ := config.ReadSetting(next, key)
		if newValue != oldValue {
			values[key] = newValue
		}
	}
	if len(values) == 0 {
		return nil, &Error{Status: 400, Code: "invalid_request",
			Message: "the submitted values change nothing"}
	}

	// At least one machine must hold a certificate before the switch can
	// take effect: an active client
	// certificate is required whenever the result enforces mTLS (mtls_mode
	// required) or goes public — otherwise the operator locks themselves
	// out and the switch can only be saved by the revert timer.
	if next.MTLSMode == config.MTLSRequired || next.Exposure == "public" {
		n, err := m.st.CountActiveClientCertificates(now.UTC().Format(time.RFC3339))
		if err != nil {
			return nil, &Error{Status: 500, Code: "internal",
				Message: "counting the active client certificates failed: " + err.Error()}
		}
		if n == 0 {
			return nil, &Error{Status: 409, Code: "client_certificate_missing",
				Message: "the resulting configuration requires a client certificate, but no active one is enrolled",
				Hint:    "enroll a client certificate for an agent first (dashboard „Token & mTLS“ → „Agent einrichten“, or aiploy mtls enroll-token + aiploy mtls enroll)"}
		}
	}

	rows, err := m.st.SettingsAll()
	if err != nil {
		return nil, &Error{Status: 500, Code: "internal",
			Message: "reading the stored settings failed: " + err.Error()}
	}
	previous := map[string]store.PreviousValue{}
	for key := range values {
		old, ok := rows[key]
		previous[key] = store.PreviousValue{Value: old, HadRow: ok}
	}
	gen, err := randomGeneration()
	if err != nil {
		return nil, &Error{Status: 500, Code: "internal",
			Message: "generating the generation marker failed: " + err.Error()}
	}
	row := store.PendingSwitch{
		Generation:   gen,
		Changes:      values,
		Previous:     previous,
		ConfirmUntil: now.Add(time.Duration(confirmSeconds) * time.Second).UTC().Format(time.RFC3339),
		CreatedAt:    now.UTC().Format(time.RFC3339),
	}
	confirmUntil, perr := time.Parse(time.RFC3339, row.ConfirmUntil)
	if perr != nil {
		// Unreachable: StartSwitch formats the deadline itself with RFC3339.
		return nil, &Error{Status: 500, Code: "internal", Message: "formatting the deadline failed"}
	}
	if err := m.st.PutPendingSettings(row); err != nil {
		return nil, &Error{Status: 500, Code: "internal",
			Message: "writing the pending switch failed: " + err.Error()}
	}

	// The pending render: confirmed configuration + overlay + generation,
	// loaded WITHOUT persisting. On a load error the row is deleted again —
	// nothing changed (Caddy keeps running the previous configuration; and
	// because the file was never touched, a Caddy restart also runs the
	// previous configuration).
	if err := m.loadRenderedLocked(next, gen, false); err != nil {
		_ = m.st.DeletePendingSettings()
		return nil, &Error{Status: 502, Code: "proxy_reload_failed",
			Message: "Caddy rejected the switched configuration: " + err.Error(),
			Hint:    "nothing was changed; the previous configuration stays active"}
	}

	m.pending = &pendingState{
		gen:          gen,
		changes:      values,
		previous:     previous,
		confirmUntil: confirmUntil,
		createdAt:    now.UTC(),
	}
	// The audit carries the key names only (the values are in the pending
	// object, shown by GET /v1/settings/pending).
	act := actorOf(actor)
	m.st.Audit(act.TokenID, "settings.proxy_pending", strings.Join(sortedSettingKeys(values), ","), 202, actorIP(act))
	log.Printf("settings: guarded switch pending (%s), confirm until %s, generation %s",
		strings.Join(sortedSettingKeys(values), ","), row.ConfirmUntil, gen)
	m.armTimerLocked()
	return m.pendingCopyLocked(), nil
}

// armTimerLocked (re-)arms the revert timer for the pending switch. The
// timer compares the generation inside the switch mutex: a confirm, a new
// switch or a revert stopped the timer before it can act.
func (m *Manager) armTimerLocked() {
	m.stopTimerLocked()
	if m.pending == nil {
		return
	}
	gen := m.pending.gen
	delay := time.Until(m.pending.confirmUntil)
	if delay < 0 {
		// A deadline in the past (a switch started while the clock jumped):
		// the timer fires on the next tick of the runtime.
		delay = 0
	}
	m.timerStop = m.timerStart(delay, func() { m.timerFired(gen) })
}

// stopTimerLocked stops the active revert timer.
func (m *Manager) stopTimerLocked() {
	if m.timerStop != nil {
		m.timerStop()
		m.timerStop = nil
	}
}

// timerFired runs when the confirmation window ends without a
// confirmation: the deadline and the generation are compared inside the
// switch mutex, so only the switch that armed this timer is reverted.
func (m *Manager) timerFired(gen string) {
	m.switchMu.Lock()
	defer m.switchMu.Unlock()
	if m.pending == nil || m.pending.gen != gen {
		return
	}
	if err := m.revertLocked("timeout", time.Now()); err != nil {
		log.Printf("warn: settings: the timed revert of the guarded switch failed: %v", err)
	}
}

// Confirm keeps the switched configuration (spec 07 §4.1.2): the proof is
// the generation header the switched configuration stamped — a request
// that carries it reached the daemon through the switched configuration.
// The confirm loads and persists the Caddyfile WITHOUT a generation marker
// and moves the changed rows into the settings table in one transaction
// with the delete of the pending row. The caller holds no locks; the
// operation runs under the switch mutex.
func (m *Manager) Confirm(generation string, now time.Time, actor ...Actor) (*Snapshot, error) {
	m.switchMu.Lock()
	defer m.switchMu.Unlock()
	p := m.pending
	if p == nil {
		return nil, &Error{Status: 409, Code: "pending_settings",
			Message: "no guarded switch is pending"}
	}
	if !now.Before(p.confirmUntil) {
		// The timer wins (it may not have fired yet): the switch is (about
		// to be) reverted, the confirmation is refused.
		return nil, &Error{Status: 409, Code: "pending_settings",
			Message: "the confirmation window has expired; the switch is reverted",
			Hint:    "GET /v1/settings/pending shows the state"}
	}
	if generation != p.gen {
		// Caddy runs another configuration — a restart in between lost the
		// in-memory configuration (it starts from the file, which never
		// carries the pending render). Load the pending render again so the
		// operator can confirm through the switched configuration.
		cfg, gen, _ := m.proxySnapshotLocked()
		if err := m.loadRenderedLocked(cfg, gen, false); err != nil {
			return nil, &Error{Status: 502, Code: "proxy_reload_failed",
				Message: "loading the pending configuration again failed: " + err.Error()}
		}
		act := actorOf(actor)
		m.st.Audit(act.TokenID, "settings.pending_reloaded", "", 409, actorIP(act))
		log.Printf("settings: confirm with a stale generation (Caddy was restarted in between); the pending configuration was loaded again")
		return nil, &Error{Status: 409, Code: "pending_settings",
			Message: "the generation does not match the pending switch (Caddy was restarted in between)",
			Hint:    "the pending configuration was loaded again; confirm again"}
	}

	// Confirmed: render fresh from the store with the overlay and load +
	// persist the Caddyfile WITHOUT a generation marker — the persisted
	// file never contains a pending marker.
	cfg, _, _ := m.proxySnapshotLocked()
	if err := m.loadRenderedLocked(cfg, "", true); err != nil {
		// The pending row stays; the timer reverts if the operator does not
		// retry. The error is surfaced so the operator knows Caddy/file are
		// in an unexpected state.
		return nil, &Error{Status: 500, Code: "proxy_reload_failed",
			Message: "loading or persisting the confirmed configuration failed: " + err.Error(),
			Hint:    "the pending switch stays; the revert timer restores the previous configuration at the deadline"}
	}

	cur := m.snap.Load()
	rows := map[string]string{}
	for key := range p.changes {
		value, _ := config.ReadSetting(cfg, key)
		rows[key] = value
	}
	n, err := m.st.ConfirmPendingSettings(rows, p.gen)
	if err != nil {
		// The Caddyfile is persisted but the rows did not move: the timer
		// will revert the values and rewrite the file.
		return nil, &Error{Status: 500, Code: "internal",
			Message: "moving the confirmed settings into the database failed: " + err.Error()}
	}
	if n == 0 {
		// The pending row is gone although the generation matched: the
		// timer won (a caller that does not hold the switch mutex raced
		// with it). The daemon reloads the confirmed render.
		m.pending = nil
		m.stopTimerLocked()
		if lerr := m.loadRenderedLocked(cur.Config(), "", false); lerr != nil {
			log.Printf("warn: settings: reloading the confirmed render after the lost race failed: %v", lerr)
		}
		return nil, &Error{Status: 409, Code: "pending_settings",
			Message: "the switch was reverted by the timer"}
	}

	m.pending = nil
	m.stopTimerLocked()
	act := actorOf(actor)
	m.st.Audit(act.TokenID, "settings.confirmed", strings.Join(sortedSettingKeys(p.changes), ","), 200, actorIP(act))
	// The changed keys come from the database from now on.
	sources := map[string]Source{}
	ignored := map[string]bool{}
	for _, entry := range cur.List() {
		sources[entry.Key] = entry.Source
	}
	for key := range cur.ignored {
		ignored[key] = true
	}
	for key := range p.changes {
		sources[key] = SourceDatabase
		delete(ignored, key)
	}
	snap := newSnapshot(cfg, sources, ignored)
	m.snap.Store(snap)
	log.Printf("settings: guarded switch confirmed (%s), generation %s",
		strings.Join(sortedSettingKeys(p.changes), ","), p.gen)
	return snap, nil
}

// Revert restores the previous configuration immediately (spec 07
// §4.1.2): the previous SOURCE is restored (rows the switch created are
// deleted, old row values restored), the pending row is deleted, the
// confirmed render is loaded and persisted (idempotent), and the revert is
// audited with the reason (operator, timeout, daemon_restart).
func (m *Manager) Revert(reason string, now time.Time, actor ...Actor) error {
	m.switchMu.Lock()
	defer m.switchMu.Unlock()
	return m.revertLocked(reason, now, actor...)
}

// revertLocked is Revert for callers that hold the switch mutex (the
// revert timer).
func (m *Manager) revertLocked(reason string, now time.Time, actor ...Actor) error {
	p := m.pending
	if p == nil {
		return &Error{Status: 409, Code: "pending_settings",
			Message: "no guarded switch is pending"}
	}
	_ = now
	cur := m.snap.Load()
	if err := m.st.RevertPendingSettings(p.previous, p.gen); err != nil {
		return &Error{Status: 500, Code: "internal",
			Message: "restoring the previous settings failed: " + err.Error()}
	}
	m.pending = nil
	m.stopTimerLocked()
	// The confirmed render: load + persist, idempotent (a route refresh
	// would render the same configuration).
	if err := m.loadRenderedLocked(cur.Config(), "", true); err != nil {
		return &Error{Status: 500, Code: "proxy_reload_failed",
			Message: "loading the previous configuration failed: " + err.Error(),
			Hint:    "the database and the pending row are restored; the next route refresh repairs the file"}
	}
	act := actorOf(actor)
	m.st.Audit(act.TokenID, "settings.reverted", reason, 200, actorIP(act))
	log.Printf("settings: guarded switch reverted (%s)", reason)
	return nil
}

// DiscardPendingAtStart handles a leftover pending switch at daemon start
// (spec 07 §4.1.2): settings.New never adopts a pending row, so the
// in-memory state is empty — when the first reload succeeded (the first
// reload loaded the confirmed configuration into the running Caddy and
// persisted it) the row is deleted and audited as a revert with the reason
// daemon_restart. With a failed first reload the row is KEPT and NOT
// audited: a later start retries the revert, and a Caddy that still runs
// the switched configuration is repaired by the successful first reload
// then. It takes the switch mutex, so it cannot run while a switch starts.
func (m *Manager) DiscardPendingAtStart(now time.Time, firstReloadErr error) error {
	m.switchMu.Lock()
	defer m.switchMu.Unlock()
	row, err := m.st.PendingSettings()
	if err != nil {
		return err
	}
	if row == nil {
		return nil
	}
	if firstReloadErr == nil {
		// The first reload succeeded: the confirmed configuration runs in
		// Caddy and is persisted. The switch is discarded — the audit row
		// is written only now, because with a failed first reload the row
		// is KEPT (the switch is not reverted, a later start retries).
		if err := m.st.DeletePendingSettings(); err != nil {
			return err
		}
		m.st.Audit("", "settings.reverted", "daemon_restart", 200, actorIP(Actor{}))
		log.Printf("settings: leftover pending guarded switch discarded at daemon start (generation %s, changes %s)",
			row.Generation, strings.Join(sortedSettingKeys(row.Changes), ","))
	} else {
		log.Printf("settings: leftover pending guarded switch kept (the first reload failed: %v) — the next daemon start retries the revert", firstReloadErr)
	}
	return nil
}
