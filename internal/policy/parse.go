package policy

import (
	"encoding/json"
	"math"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// Policy limits; identical to the reference validator in spikes/s2-policy.
const (
	maxServices        = 10
	maxReplicasService = 3
	maxReplicasStack   = 6
	maxMemService      = int64(4) << 30
	maxMemStack        = int64(6) << 30
	maxCpusService     = 4.0
	maxCpusStack       = 4.0
	maxShm             = int64(256) << 20
	maxGraceSeconds    = 60.0
	defaultMem         = int64(1) << 30
	defaultCpus        = 1.0
)

// sizeUnits is checked in this order: longer suffixes first, so "mb" wins
// over "b" and "kb" over "k".
var sizeUnits = []struct {
	suffix string
	factor float64
}{
	{"kb", 1 << 10}, {"mb", 1 << 20}, {"gb", 1 << 30},
	{"k", 1 << 10}, {"m", 1 << 20}, {"g", 1 << 30}, {"b", 1},
}

var durationPattern = regexp.MustCompile(`(\d+(?:\.\d+)?)\s*(ms|h|m|s)`)

var durationUnits = map[string]float64{"ms": 0.001, "s": 1.0, "m": 60.0, "h": 3600.0}

// parseFloatLiteral mirrors Python float() for compose inputs: decimal
// numbers with optional exponent/sign, digit separators, inf/nan — but no
// hex syntax.
func parseFloatLiteral(text string) (float64, error) {
	text = strings.ReplaceAll(text, "_", "")
	if strings.ContainsAny(text, "xX") {
		return 0, strconv.ErrSyntax
	}
	return strconv.ParseFloat(text, 64)
}

// parseSize accepts numbers or strings with a size suffix (case-insensitive,
// floats allowed); 0/None/invalid return ok=false.
func parseSize(value any) (float64, bool) {
	switch v := value.(type) {
	case nil:
		return 0, false
	case bool:
		if v {
			return 1, true
		}
		return 0, true
	case json.Number:
		number, err := parseFloatLiteral(string(v))
		if err != nil {
			return 0, false
		}
		return number, true
	case string:
		text := strings.ToLower(strings.TrimSpace(v))
		for _, unit := range sizeUnits {
			if strings.HasSuffix(text, unit.suffix) {
				number, err := parseFloatLiteral(strings.TrimSuffix(text, unit.suffix))
				if err != nil {
					return 0, false
				}
				return number * unit.factor, true
			}
		}
		number, err := parseFloatLiteral(text)
		if err != nil {
			return 0, false
		}
		return number, true
	default:
		return 0, false
	}
}

// parseCpus accepts numbers or numeric strings.
func parseCpus(value any) (float64, bool) {
	switch v := value.(type) {
	case nil:
		return 0, false
	case bool:
		if v {
			return 1, true
		}
		return 0, true
	case json.Number:
		number, err := parseFloatLiteral(string(v))
		if err != nil {
			return 0, false
		}
		return number, true
	case string:
		number, err := parseFloatLiteral(strings.TrimSpace(v))
		if err != nil {
			return 0, false
		}
		return number, true
	default:
		return 0, false
	}
}

// parseDuration sums all "Ns/Nms/Nm/Nh" occurrences (e.g. "1m30s" -> 90);
// plain numbers pass through. ok=false mirrors the reference returning None.
func parseDuration(value any) (float64, bool) {
	switch v := value.(type) {
	case nil:
		return 0, false
	case bool:
		if v {
			return 1, true
		}
		return 0, true
	case json.Number:
		number, err := parseFloatLiteral(string(v))
		if err != nil {
			return 0, false
		}
		return number, true
	}
	total, found := 0.0, false
	for _, match := range durationPattern.FindAllStringSubmatch(pyString(value), -1) {
		found = true
		number, err := parseFloatLiteral(match[1])
		if err != nil {
			continue
		}
		total += number * durationUnits[match[2]]
	}
	return total, found
}

// asList: None -> empty, lists pass through, everything else becomes a
// one-element list (including objects).
func asList(value any) []any {
	if value == nil {
		return nil
	}
	if items, ok := value.([]any); ok {
		return items
	}
	return []any{value}
}

// asPairs: labels and environment entries may be an object or a list of
// "k=v" strings. Objects keep their key order.
func asPairs(value any) [][2]string {
	switch v := value.(type) {
	case *obj:
		pairs := make([][2]string, 0, v.length())
		for _, key := range v.keysInOrder() {
			pairs = append(pairs, [2]string{key, pyString(v.get(key))})
		}
		return pairs
	case string:
		// A bare string is iterable in the reference; every character is a
		// key without a value.
		pairs := make([][2]string, 0, len(v))
		for _, r := range v {
			pairs = append(pairs, [2]string{string(r), ""})
		}
		return pairs
	case []any:
		var pairs [][2]string
		for _, item := range v {
			if s, ok := item.(string); ok {
				key, rest, _ := strings.Cut(s, "=")
				pairs = append(pairs, [2]string{key, rest})
			}
		}
		return pairs
	default:
		return nil
	}
}

// pyString renders a decoded value the way Python's str() would, for the
// literal comparisons the policy makes ("host", "global"). Composite values
// never equal those literals on either side.
func pyString(value any) string {
	switch v := value.(type) {
	case nil:
		return ""
	case string:
		return v
	case bool:
		if v {
			return "true"
		}
		return "false"
	case json.Number:
		return string(v)
	case *obj:
		return "mapping"
	case []any:
		return "list"
	default:
		return ""
	}
}

// truthy mirrors Python truthiness for decoded JSON values.
func truthy(value any) bool {
	switch v := value.(type) {
	case nil:
		return false
	case bool:
		return v
	case string:
		return v != ""
	case json.Number:
		number, err := parseFloatLiteral(string(v))
		if err != nil {
			return true // unparseable numbers do not occur in decoded JSON
		}
		return number != 0
	case *obj:
		return v.length() > 0
	case []any:
		return len(v) > 0
	default:
		return true
	}
}

// iterableItems mirrors Python iteration over a decoded value: mapping keys,
// list items, string characters. Numbers and booleans are not iterable; the
// reference would raise there, the Go validator treats them as empty.
func iterableItems(value any) []any {
	switch v := value.(type) {
	case *obj:
		items := make([]any, 0, v.length())
		for _, key := range v.keysInOrder() {
			items = append(items, key)
		}
		return items
	case []any:
		return v
	case string:
		items := make([]any, 0, len(v))
		for _, r := range v {
			items = append(items, string(r))
		}
		return items
	default:
		return nil
	}
}

// pyInt converts like Python's int(): booleans become 0/1, integral numbers
// pass through, floats truncate, strings must be pure integers.
func pyInt(value any) (int64, bool) {
	switch v := value.(type) {
	case bool:
		if v {
			return 1, true
		}
		return 0, true
	case json.Number:
		text := string(v)
		if !strings.ContainsAny(text, ".eE") {
			number, err := strconv.ParseInt(text, 10, 64)
			return number, err == nil
		}
		number, err := parseFloatLiteral(text)
		if err != nil || math.IsNaN(number) || math.IsInf(number, 0) || math.Abs(number) > 9.2e18 {
			return 0, false
		}
		return int64(number), true
	case string:
		number, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
		return number, err == nil
	default:
		return 0, false
	}
}

// pyRound2 rounds to two decimals the way Python's round() does: correct
// rounding of the exact binary value with ties to even.
func pyRound2(value float64) float64 {
	rounded, err := strconv.ParseFloat(strconv.FormatFloat(value, 'f', 2, 64), 64)
	if err != nil {
		return value
	}
	return rounded
}

// truncateRunes cuts to n characters (not bytes), like a Python string slice.
func truncateRunes(text string, limit int) string {
	runes := []rune(text)
	if len(runes) <= limit {
		return text
	}
	return string(runes[:limit])
}

// joinPath mirrors os.path.join: an absolute second argument wins.
func joinPath(base, name string) string {
	if strings.HasPrefix(name, "/") {
		return name
	}
	return filepath.Join(base, name)
}

// withinRepo reports whether path lies inside the repository directory, also
// after symlink resolution. An empty repoRoot means "the path must be
// relative" (the caller gave no repository root).
func withinRepo(path any, repoRoot string) bool {
	name, ok := path.(string)
	if !ok {
		return false
	}
	if repoRoot == "" {
		return !strings.HasPrefix(name, "/")
	}
	candidate := name
	if !strings.HasPrefix(name, "/") {
		candidate = filepath.Join(repoRoot, name)
	}
	realRoot := realPath(repoRoot)
	real := realPath(candidate)
	return real == realRoot || strings.HasPrefix(real, realRoot+"/")
}

// realPath resolves symlinks like os.path.realpath(strict=False): the result
// is always absolute, resolved as far as the deepest existing ancestor, with
// the missing tail appended unchanged.
func realPath(path string) string {
	if !filepath.IsAbs(path) {
		if absolute, err := filepath.Abs(path); err == nil {
			path = absolute
		}
	}
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		return filepath.Clean(resolved)
	}
	absolute, err := filepath.Abs(path)
	if err != nil {
		return filepath.Clean(path)
	}
	parts := strings.Split(absolute, "/")
	for i := len(parts) - 1; i >= 1; i-- {
		prefix := strings.Join(parts[:i], "/")
		if prefix == "" {
			prefix = "/"
		}
		resolved, err := filepath.EvalSymlinks(prefix)
		if err != nil {
			continue
		}
		tail := strings.Join(parts[i:], "/")
		if tail == "" {
			return filepath.Clean(resolved)
		}
		return filepath.Clean(resolved + "/" + tail)
	}
	return absolute
}
