package policy

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// --- helpers ---------------------------------------------------------------

func cfgFromJSON(t *testing.T, text string) any {
	t.Helper()
	value, err := decodeJSONOrdered([]byte(text))
	if err != nil {
		t.Fatalf("decoding test config: %v", err)
	}
	return value
}

// ruleSet returns the set of rules produced by validate.
func ruleSet(t *testing.T, cfg any, repoRoot string) map[string]bool {
	t.Helper()
	rules := map[string]bool{}
	for _, violation := range validateConfig(cfg, repoRoot) {
		rules[violation.Rule] = true
	}
	return rules
}

func rulesString(rules map[string]bool) []string {
	keys := make([]string, 0, len(rules))
	for key := range rules {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func scanRules(t *testing.T, dir, name, text string) map[string]bool {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("creating %s: %v", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		t.Fatalf("writing %s: %v", path, err)
	}
	var violations []Violation
	if err := scanRawFile(path, dir, &violations, map[string]struct{}{}, 0); err != nil {
		t.Fatalf("scanRawFile: %v", err)
	}
	rules := map[string]bool{}
	for _, violation := range violations {
		rules[violation.Rule] = true
	}
	return rules
}

// --- parsing tests (ported from the reference unit tests) ------------------

func TestParseSizes(t *testing.T) {
	cases := []struct {
		input any
		want  float64
	}{
		{"1g", 1 << 30},
		{"256m", 256 << 20},
		{"1gb", 1 << 30},
		{"512MB", 512 << 20},
		{json.Number("1073741824"), 1073741824},
		{"1.5g", 1.5 * (1 << 30)},
	}
	for _, c := range cases {
		got, ok := parseSize(c.input)
		if !ok || got != c.want {
			t.Errorf("parseSize(%v) = %v, %v; want %v", c.input, got, ok, c.want)
		}
	}
	if _, ok := parseSize("abc"); ok {
		t.Error(`parseSize("abc") should fail`)
	}
	if _, ok := parseSize(nil); ok {
		t.Error("parseSize(nil) should fail")
	}
}

func TestParseDurations(t *testing.T) {
	for input, want := range map[string]float64{
		"1m30s": 90,
		"500ms": 0.5,
		"10m":   600,
	} {
		got, ok := parseDuration(input)
		if !ok || got != want {
			t.Errorf("parseDuration(%q) = %v, %v; want %v", input, got, ok, want)
		}
	}
	if _, ok := parseDuration("soon"); ok {
		t.Error(`parseDuration("soon") should fail`)
	}
}

func TestIsLocalImage(t *testing.T) {
	for _, image := range []string{
		"localhost:5000/a", "127.0.0.1/a", "10.0.0.5:5000/a", "192.168.1.2/a",
		"172.16.0.1/a", "169.254.169.254/a", "host.docker.internal/a", "[::1]/a",
		"localhost/a", "0.0.0.0/a", "192.0.2.1/a", "[::ffff:10.0.0.1]:5000/a",
	} {
		if !isLocalImage(image) {
			t.Errorf("isLocalImage(%q) = false, want true", image)
		}
	}
	for _, image := range []string{
		"nginx:alpine", "library/nginx", "bitnami/redis:7", "ghcr.io/o/a:1",
		"registry.example.com/a", "quay.io/x/y", "8.8.8.8/a", "1.1.1.1/a",
		"100.64.0.1/a", "LOCALHOST:5000/a",
	} {
		if isLocalImage(image) {
			t.Errorf("isLocalImage(%q) = true, want false", image)
		}
	}
	if isLocalImage("") || isLocalImage(nil) || isLocalImage(json.Number("1")) {
		t.Error("empty/missing/non-string images must not be local")
	}
}

// --- validate tests (ported from the reference unit tests) -----------------

func TestValidateCleanMinimal(t *testing.T) {
	rules := ruleSet(t, cfgFromJSON(t, `{"services":{"web":{"image":"nginx:alpine"}}}`), "")
	if len(rules) != 0 {
		t.Errorf("expected no violations, got %v", rulesString(rules))
	}
}

func TestValidateBindInsideRepoAllowed(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "data"), 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := cfgFromJSON(t, fmt.Sprintf(
		`{"services":{"web":{"image":"nginx:alpine","volumes":[{"type":"bind","source":%q,"target":"/data"}]}}}`,
		filepath.Join(root, "data")))
	rules := ruleSet(t, cfg, root)
	if len(rules) != 0 {
		t.Errorf("expected no violations, got %v", rulesString(rules))
	}
}

func TestValidateSymlinkEscapeRejected(t *testing.T) {
	root := t.TempDir()
	if err := os.Symlink("/etc", filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	cfg := cfgFromJSON(t, `{"services":{"web":{"image":"nginx:alpine","volumes":[{"type":"bind","source":"link","target":"/host"}]}}}`)
	if !ruleSet(t, cfg, root)["bind_mount_outside_repo"] {
		t.Error("expected bind_mount_outside_repo for a symlink escaping the repo")
	}
}

func TestValidateAbsoluteBindWithoutRootRejected(t *testing.T) {
	cfg := cfgFromJSON(t, `{"services":{"web":{"volumes":[{"type":"bind","source":"/etc","target":"/host"}]}}}`)
	if !ruleSet(t, cfg, "")["bind_mount_outside_repo"] {
		t.Error("expected bind_mount_outside_repo without a repo root")
	}
}

func TestValidateStackTotals(t *testing.T) {
	services := map[string]string{}
	for _, name := range []string{"a", "b"} {
		services[name] = fmt.Sprintf(`{"image":"nginx:alpine","deploy":{"resources":{"limits":{"memory":"4g"}}}}`)
	}
	cfg := cfgFromJSON(t, fmt.Sprintf(`{"services":{%q:%s,%q:%s}}`, "a", services["a"], "b", services["b"]))
	if !ruleSet(t, cfg, "")["stack_memory_exceeded"] {
		t.Error("expected stack_memory_exceeded for 2 x 4g")
	}
	cfg = cfgFromJSON(t, `{"services":{"a":{"image":"nginx:alpine","deploy":{"resources":{"limits":{"cpus":"3"}}}},"b":{"image":"nginx:alpine","deploy":{"resources":{"limits":{"cpus":"3"}}}}}}`)
	if !ruleSet(t, cfg, "")["stack_cpu_exceeded"] {
		t.Error("expected stack_cpu_exceeded for 2 x 3 cpus")
	}
}

func TestValidateReplicas(t *testing.T) {
	if !ruleSet(t, cfgFromJSON(t, `{"services":{"a":{"deploy":{"replicas":5}}}}`), "")["too_many_replicas"] {
		t.Error("expected too_many_replicas for replicas 5")
	}
	cfg := cfgFromJSON(t, `{"services":{"a":{"deploy":{"replicas":3}},"b":{"deploy":{"replicas":3}},"c":{"deploy":{"replicas":3}}}}`)
	if !ruleSet(t, cfg, "")["too_many_replicas_total"] {
		t.Error("expected too_many_replicas_total for 3 x 3 replicas")
	}
}

func TestValidateLabelsForms(t *testing.T) {
	if !ruleSet(t, cfgFromJSON(t, `{"services":{"web":{"labels":["aiploy.project=x"]}}}`), "")["platform_label"] {
		t.Error("expected platform_label for list-form labels")
	}
	if !ruleSet(t, cfgFromJSON(t, `{"services":{"web":{"labels":{"com.docker.compose.project":"x"}}}}`), "")["platform_label"] {
		t.Error("expected platform_label for object-form labels")
	}
}

func TestValidateSecretReference(t *testing.T) {
	cfg := cfgFromJSON(t, `{"services":{"db":{"secrets":["pw"]}},"secrets":{"pw":{"file":"./pw.txt"}}}`)
	if len(ruleSet(t, cfg, ".")) != 0 {
		t.Errorf("expected no violations for a repo secret, got %v", rulesString(ruleSet(t, cfg, ".")))
	}
	cfg = cfgFromJSON(t, `{"services":{"db":{"secrets":["../../etc/shadow"]}}}`)
	if !ruleSet(t, cfg, "/tmp")["secret_outside_repo"] {
		t.Error("expected secret_outside_repo for an escaping secret path")
	}
}

func TestValidateUlimitsAndShm(t *testing.T) {
	rules := ruleSet(t, cfgFromJSON(t, `{"services":{"web":{"ulimits":{"nofile":{"soft":1024,"hard":2048},"nproc":100},"shm_size":"512m"}}}`), "")
	if !rules["ulimits"] {
		t.Error("expected ulimits violation for nproc")
	}
	if !rules["shm_size"] {
		t.Error("expected shm_size violation for 512m")
	}
}

func TestValidateHostNamespaces(t *testing.T) {
	for _, key := range []string{"pid", "ipc", "uts", "userns_mode", "cgroup"} {
		cfg := cfgFromJSON(t, fmt.Sprintf(`{"services":{"web":{%q:"host"}}}`, key))
		if !ruleSet(t, cfg, "")[key+"_host"] {
			t.Errorf("expected %s_host violation", key)
		}
	}
}

func TestValidateInvalidConfig(t *testing.T) {
	if !ruleSet(t, cfgFromJSON(t, `{}`), "")["invalid_config"] {
		t.Error("expected invalid_config for an empty document")
	}
}

// --- value semantics -------------------------------------------------------

func TestValueTypesStayInts(t *testing.T) {
	var serviceDefs []string
	for i := 1; i <= 11; i++ {
		serviceDefs = append(serviceDefs, fmt.Sprintf(`"s%d":{"image":"nginx:alpine"}`, i))
	}
	cfg := cfgFromJSON(t, `{"services":{`+strings.Join(serviceDefs, ",")+`}}`)
	violations := validateConfig(cfg, "")
	valueJSON := map[string]string{}
	for _, violation := range violations {
		encoded, err := json.Marshal(violation.Value)
		if err != nil {
			t.Fatalf("marshaling value: %v", err)
		}
		valueJSON[violation.Rule] = string(encoded)
	}
	if valueJSON["too_many_services"] != "11" {
		t.Errorf("too_many_services value = %s, want the integer 11", valueJSON["too_many_services"])
	}
	violations = validateConfig(cfgFromJSON(t, `{"services":{"a":{"image":"n","deploy":{"resources":{"limits":{"memory":"4g"}}}},"b":{"image":"n","deploy":{"resources":{"limits":{"memory":"4g"}}}}}}`), "")
	for _, violation := range violations {
		if violation.Rule == "stack_memory_exceeded" {
			encoded, _ := json.Marshal(violation.Value)
			if string(encoded) != "8589934592" {
				t.Errorf("stack_memory_exceeded value = %s, want the integer 8589934592", encoded)
			}
		}
		if violation.Rule == "privileged" {
			t.Error("unexpected privileged violation")
		}
	}
	violations = validateConfig(cfgFromJSON(t, `{"services":{"web":{"privileged":true,"mem_swappiness":60}}}`), "")
	seen := map[string]string{}
	for _, violation := range violations {
		encoded, _ := json.Marshal(violation.Value)
		seen[violation.Rule] = string(encoded)
	}
	if seen["privileged"] != "true" {
		t.Errorf("privileged value = %s, want true", seen["privileged"])
	}
	if seen["mem_swappiness"] != "60" {
		t.Errorf("mem_swappiness value = %s, want the raw integer 60", seen["mem_swappiness"])
	}
}

func TestViolationOrderFollowsInput(t *testing.T) {
	violations := validateConfig(cfgFromJSON(t,
		`{"services":{"zweb":{"privileged":true,"network_mode":"host"},"aweb":{"privileged":true}}}`), "")
	var got []string
	for _, violation := range violations {
		got = append(got, violation.Service+"/"+violation.Rule)
	}
	want := []string{"zweb/privileged", "zweb/network_mode", "aweb/privileged"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("violation order = %v, want %v", got, want)
	}
}

// --- raw scan tests (ported from the reference unit tests) -----------------

func TestRawScanEnvFileOutside(t *testing.T) {
	rules := scanRules(t, t.TempDir(), "c.yaml", "services:\n  web:\n    image: x\n    env_file:\n      - /etc/environment\n")
	if !rules["env_file_outside_repo"] {
		t.Error("expected env_file_outside_repo")
	}
}

func TestRawScanEnvFileInsideOK(t *testing.T) {
	rules := scanRules(t, t.TempDir(), "c.yaml", "services:\n  web:\n    image: x\n    env_file:\n      - ./app.env\n")
	if rules["env_file_outside_repo"] {
		t.Error("env_file inside the repo must not be reported")
	}
}

func TestRawScanMemSwappiness(t *testing.T) {
	rules := scanRules(t, t.TempDir(), "c.yaml", "services:\n  web:\n    image: x\n    mem_swappiness: 0\n")
	if !rules["mem_swappiness"] {
		t.Error("expected mem_swappiness")
	}
}

func TestRawScanIncludeFollowed(t *testing.T) {
	root := t.TempDir()
	rules := scanRules(t, root, "sub.yaml", "services:\n  web:\n    image: x\n    env_file:\n      - /etc/shadow\n")
	if !rules["env_file_outside_repo"] {
		t.Fatal("setup: sub.yaml should be flagged on its own")
	}
	main := scanRules(t, root, "main.yaml", "include:\n  - ./sub.yaml\n")
	if !main["env_file_outside_repo"] {
		t.Error("expected env_file_outside_repo via include")
	}
}

func TestRawScanFailsClosed(t *testing.T) {
	cases := map[string]string{
		"malformed":         "services: [unclosed",
		"unknown tag":       "services:\n  web:\n    image: x\n    cap_add: !override [SYS_ADMIN]\n",
		"multiple docs":     "services: {}\n---\nservices: {}\n",
		"non-mapping merge": "services:\n  web:\n    <<: 5\n",
	}
	for name, text := range cases {
		rules := scanRules(t, t.TempDir(), "c.yaml", text)
		if !rules["invalid_raw_yaml"] {
			t.Errorf("%s: expected invalid_raw_yaml, got %v", name, rulesString(rules))
		}
	}
}

func TestRawScanMergeKeysFollowed(t *testing.T) {
	text := "x-common: &common\n  mem_swappiness: 0\nservices:\n  web:\n    <<: *common\n    image: x\n"
	rules := scanRules(t, t.TempDir(), "c.yaml", text)
	if !rules["mem_swappiness"] {
		t.Error("expected mem_swappiness through an anchor merge")
	}
}

func TestRawScanEmptyAndNullDocuments(t *testing.T) {
	for _, text := range []string{"", "null\n", "---\n"} {
		rules := scanRules(t, t.TempDir(), "c.yaml", text)
		if len(rules) != 0 {
			t.Errorf("document %q: expected no violations, got %v", text, rulesString(rules))
		}
	}
}

func TestRawScanUnreadableFileIsError(t *testing.T) {
	var violations []Violation
	err := scanRawFile(filepath.Join(t.TempDir(), "does-not-exist.yaml"), "", &violations, map[string]struct{}{}, 0)
	if err == nil {
		t.Error("an unreadable raw file must be a hard error, not a pass")
	}
}

// --- corpus tests ----------------------------------------------------------

type corpusManifest struct {
	Malicious map[string]string `json:"malicious"`
	Benign    []string          `json:"benign"`
	LocalSkip []string          `json:"local_skip"`
}

// corpusRoot locates the corpus when the test runs from the package
// directory; a repository checkout is required.
func corpusRoot(t *testing.T) string {
	t.Helper()
	root := filepath.Join("..", "..", "test", "compose-corpus")
	if _, err := os.Stat(filepath.Join(root, "manifest.json")); err != nil {
		if out, err := exec.Command("git", "rev-parse", "--show-toplevel").Output(); err == nil {
			root = filepath.Join(strings.TrimSpace(string(out)), "test", "compose-corpus")
		}
	}
	if _, err := os.Stat(filepath.Join(root, "manifest.json")); err != nil {
		t.Skipf("compose corpus not found: %v", err)
	}
	return root
}

func loadManifest(t *testing.T, corpus string) corpusManifest {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(corpus, "manifest.json"))
	if err != nil {
		t.Fatalf("reading manifest: %v", err)
	}
	var manifest corpusManifest
	if err := json.Unmarshal(data, &manifest); err != nil {
		t.Fatalf("parsing manifest: %v", err)
	}
	return manifest
}

// pseudoResolve approximates `compose config` for the corpus files without
// Docker: it parses the raw YAML (anchors and merge keys resolved, compose
// tags treated as transparent) and rewrites short volume syntax into long
// syntax — the same normalization the local spike check used.
func pseudoResolve(t *testing.T, path string) any {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading %s: %v", path, err)
	}
	doc, err := parseYAMLDocument(data, false)
	if err != nil {
		t.Fatalf("parsing %s: %v", path, err)
	}
	if doc == nil {
		return nil
	}
	normalizeShortVolumes(doc)
	return doc
}

func normalizeShortVolumes(doc *obj) {
	services := objectOf(doc.get("services"))
	for _, name := range services.keysInOrder() {
		service := objectOf(services.get(name))
		if service == nil {
			continue
		}
		volumes, ok := service.get("volumes").([]any)
		if !ok {
			continue
		}
		normalized := make([]any, 0, len(volumes))
		for _, volume := range volumes {
			if text, ok := volume.(string); ok {
				normalized = append(normalized, shortVolumeToObject(text))
			} else {
				normalized = append(normalized, volume)
			}
		}
		service.set("volumes", normalized)
	}
}

func shortVolumeToObject(entry string) *obj {
	volume := newObject()
	if rest, ok := strings.CutPrefix(entry, "//./pipe/"); ok {
		source, target, _ := strings.Cut(rest, ":")
		volume.set("type", "npipe")
		volume.set("source", "//./pipe/"+source)
		volume.set("target", target)
		return volume
	}
	parts := strings.Split(entry, ":")
	source := parts[0]
	target := ""
	if len(parts) > 1 {
		target = parts[1]
	}
	options := ""
	if len(parts) > 2 {
		options = parts[2]
	}
	kind := "volume"
	if strings.HasPrefix(source, "/") || strings.HasPrefix(source, ".") || strings.HasPrefix(source, "~") {
		kind = "bind"
	}
	volume.set("type", kind)
	volume.set("source", source)
	volume.set("target", target)
	volume.set("read_only", containsToken(options, "ro"))
	return volume
}

func containsToken(list, token string) bool {
	for _, item := range strings.Split(list, ",") {
		if item == token {
			return true
		}
	}
	return false
}

// corpusRules combines the pseudo-resolved validation with the raw scan —
// the same two inputs the parity harness feeds the validators.
func corpusRules(t *testing.T, path, dir string) map[string]bool {
	t.Helper()
	cfg := pseudoResolve(t, path)
	rules := ruleSet(t, cfg, dir)
	var scanned []Violation
	if err := scanRawFile(path, dir, &scanned, map[string]struct{}{}, 0); err != nil {
		t.Fatalf("raw scan of %s: %v", path, err)
	}
	for _, violation := range scanned {
		rules[violation.Rule] = true
	}
	return rules
}

func TestCorpusAgainstManifest(t *testing.T) {
	corpus := corpusRoot(t)
	manifest := loadManifest(t, corpus)

	t.Run("malicious", func(t *testing.T) {
		names := make([]string, 0, len(manifest.Malicious))
		for name := range manifest.Malicious {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			rule := manifest.Malicious[name]
			t.Run(name, func(t *testing.T) {
				if containsToken(strings.Join(manifest.LocalSkip, ","), name) {
					t.Skip("only checkable with the real compose resolver (extends/include); covered by test/policy-parity.sh on the Docker host")
				}
				path := filepath.Join(corpus, "malicious", name)
				rules := corpusRules(t, path, filepath.Join(corpus, "malicious"))
				if !rules[rule] {
					t.Errorf("expected rule %q, got %v", rule, rulesString(rules))
				}
			})
		}
	})

	t.Run("benign", func(t *testing.T) {
		names := append([]string(nil), manifest.Benign...)
		sort.Strings(names)
		for _, name := range names {
			t.Run(name, func(t *testing.T) {
				path := filepath.Join(corpus, "benign", name)
				rules := corpusRules(t, path, filepath.Join(corpus, "benign"))
				if len(rules) != 0 {
					t.Errorf("expected no violations, got %v", rulesString(rules))
				}
			})
		}
	})
}
