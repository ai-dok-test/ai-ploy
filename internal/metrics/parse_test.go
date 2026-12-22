package metrics

import (
	"math"
	"os"
	"strings"
	"testing"

	"aiploy/internal/store"
)

// The fixtures of the spike S-D2 (docker 29, test-03), copied to
// testdata/: 23 containers, two labelled spike containers, three
// unlabelled spike containers and the 18 platform containers.
func fixtureStats(t *testing.T) []byte {
	t.Helper()
	data, err := os.ReadFile("testdata/docker-stats.jsonl")
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	return data
}

func fixturePS(t *testing.T) []byte {
	t.Helper()
	data, err := os.ReadFile("testdata/docker-ps.tsv")
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	return data
}

// kib and mib compute the byte values the parser must produce (the parser
// rounds to whole bytes).
func kib(v float64) int64 { return int64(math.Round(v * 1024)) }
func mib(v float64) int64 { return int64(math.Round(v * 1048576)) }
func gib(v float64) int64 { return int64(math.Round(v * 1073741824)) }

// The Docker units: binary KiB/MiB/GiB, decimal kB/MB, plain bytes.
func TestParseDockerBytes(t *testing.T) {
	cases := []struct {
		in   string
		want int64
	}{
		{"372KiB", 372 * 1024},
		{"4GiB", 4 << 30},
		{"12.5MB", 12_500_000}, // decimal MB (docker's unit for 10^6)
		{"1.03kB", 1030},       // decimal kB
		{"69.6kB", 69600},
		{"0B", 0},
		{"100", 100}, // plain bytes without a unit
		{"4.777MiB", mib(4.777)},
		{"14.05MiB", mib(14.05)},
		{"2.341GB", 2_341_000_000},
		{"1TiB", 1 << 40},
		{" 372KiB ", 372 * 1024},
	}
	for _, c := range cases {
		got, ok := parseDockerBytes(c.in)
		if !ok || got != c.want {
			t.Errorf("parseDockerBytes(%q) = %d, %v; want %d", c.in, got, ok, c.want)
		}
	}
	for _, bad := range []string{"", "abc", "12 QB", "1e3", "-5B", "%"} {
		if _, ok := parseDockerBytes(bad); ok {
			t.Errorf("parseDockerBytes(%q) must not parse", bad)
		}
	}
}

// A record with unparsable numbers is skipped, not fatal.
func TestParseStatsSkipsBrokenRecords(t *testing.T) {
	out := []byte(`{"Container":"` + fullID("a") + `","CPUPerc":"oops","MemUsage":"1MiB / 2GiB","PIDs":"3"}
{"Container":"` + fullID("b") + `","CPUPerc":"1.5%","MemUsage":"broken","PIDs":"3"}
{"Container":"` + fullID("c") + `","CPUPerc":"1.5%","MemUsage":"1MiB / 2GiB","PIDs":"x"}
not json at all
{"Container":"` + fullID("d") + `","CPUPerc":"2.0%","MemUsage":"3MiB / 4GiB","PIDs":"7"}
{"CPUPerc":"2.0%","MemUsage":"3MiB / 4GiB","PIDs":"7"}
`)
	rows := parseStatsOutput(out)
	if len(rows) != 1 {
		t.Fatalf("parsed %d rows, want 1 (only the intact record)", len(rows))
	}
	if rows[0].ID != fullID("d") || rows[0].CPU != 2 || rows[0].MemBytes != mib(3) || rows[0].MemLimit != gib(4) || rows[0].Pids != 7 {
		t.Fatalf("row = %+v", rows[0])
	}
}

// fullID builds a 64-hex test container id from a short name.
func fullID(name string) string {
	id := ""
	for len(id) < 64 {
		id += name
	}
	return id[:64]
}

// rowByIDPrefix finds the parsed stats row of a container by the first
// twelve hex characters of its id (the fixture ids are random 64-hex
// values, the tests name them by their short form).
func rowByIDPrefix(t *testing.T, rows []containerStat, prefix string) containerStat {
	t.Helper()
	for _, r := range rows {
		if strings.HasPrefix(r.ID, prefix) {
			return r
		}
	}
	t.Fatalf("no row with id prefix %s", prefix)
	return containerStat{}
}

// labelByIDPrefix finds the compose label of a fixture container by the
// short form of its id.
func labelByIDPrefix(t *testing.T, labels map[string]string, prefix string) string {
	t.Helper()
	for id, label := range labels {
		if strings.HasPrefix(id, prefix) {
			return label
		}
	}
	t.Fatalf("no label for id prefix %s", prefix)
	return ""
}

// Parser against the fixture of S-D2: all 23 records parse, the values of
// the load spike and the Docker units are correct.
func TestParseStatsFixture(t *testing.T) {
	rows := parseStatsOutput(fixtureStats(t))
	if len(rows) != 23 {
		t.Fatalf("parsed %d rows, want 23", len(rows))
	}
	// Slot container of the spike compose project.
	r := rowByIDPrefix(t, rows, "705ef911ea19")
	if r.CPU != 0 || r.MemBytes != kib(376) || r.MemLimit != gib(4) || r.Pids != 1 {
		t.Errorf("sd2-compose-slot = %+v", r)
	}
	// The three loaded spike containers: 100 % ≈ one core each.
	for id, want := range map[string]float64{"05a87a554edc": 100.50, "f9264a9ee20f": 100.79, "b35c3d39be1e": 100.15} {
		r := rowByIDPrefix(t, rows, id)
		if r.CPU != want {
			t.Errorf("CPU of %s = %v, want %v", id, r.CPU, want)
		}
	}
	// Platform containers: Docker units (4.777MiB used, 1GiB limit).
	r = rowByIDPrefix(t, rows, "353ce6b07b21")
	if r.MemBytes != mib(4.777) || r.MemLimit != gib(1) || r.Pids != 5 {
		t.Errorf("apptest-beta-a-web = %+v", r)
	}
	r = rowByIDPrefix(t, rows, "21c580d09532")
	if r.MemBytes != mib(15.43) || r.Pids != 6 || r.CPU != 0.44 {
		t.Errorf("shop-dev-cache = %+v", r)
	}
}

// The ps fixture: the label is the last column, containers without a
// compose label are dropped.
func TestParsePSFixture(t *testing.T) {
	labels := parsePSOutput(fixturePS(t))
	if len(labels) != 20 {
		t.Fatalf("%d labelled containers, want 20 (23 minus the three unlabelled spike containers)", len(labels))
	}
	if got := labelByIDPrefix(t, labels, "705ef911ea19"); got != "aiploy-sd2fix-dev-feature-x-b" {
		t.Errorf("label of the spike slot container = %q", got)
	}
	if got := labelByIDPrefix(t, labels, "353ce6b07b21"); got != "aiploy-apptest-beta-a" {
		t.Errorf("label of the beta slot container = %q", got)
	}
	for id := range labels {
		if strings.HasPrefix(id, "05a87a554edc") {
			t.Error("the unlabelled spike container must not have a label")
		}
	}
	// The 2-column format of the real format string also parses.
	labels = parsePSOutput([]byte(fullID("a") + "\taiploy-shop-dev\n" + fullID("b") + "\t\n"))
	if len(labels) != 1 || labels[fullID("a")] != "aiploy-shop-dev" {
		t.Errorf("2-column parse = %v", labels)
	}
}

// Assignment over the compose project label against the fixture: the 18
// platform containers land on the environments of the store (candidates
// from BaseProjectName/SlotProjectName), the two labelled spike containers
// on their labels, the three unlabelled ones on nobody. CPU/memory/pids
// sums over base project and slot project.
func TestAssignStatsFixture(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(dir+"/aiploy.db", dir+"/master.key")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()
	envs := []struct{ project, kind, branch string }{
		{"apptest", "dev", ""}, {"apptest", "preview", ""}, {"apptest", "beta", ""},
		{"mcp-shop", "dev", ""}, {"p9shop", "beta", ""},
		{"fulltest3", "dev", ""}, {"fulltest3", "preview", ""}, {"fulltest3", "beta", ""},
		{"shop", "dev", ""}, {"sd2fix", "preview", ""},
	}
	groups := map[string]string{}
	for _, e := range envs {
		if _, err := st.CreateEnvironment(e.project, e.kind, e.branch, "lan"); err != nil {
			t.Fatalf("create environment: %v", err)
		}
		env, _ := st.EnvironmentByBranch(e.project, e.kind, e.branch)
		for label, key := range candidateProjects(env) {
			groups[label] = key
		}
	}
	// The spike branch container carries the label of an older naming
	// scheme (S-D2 fixture). The assignment accepts any label it is given
	// as a candidate: the test hands the fixture label in directly.
	groups["aiploy-sd2fix-dev-feature-x-b"] = "sd2fix/dev@feature-x"

	sums := AssignStats(parseStatsOutput(fixtureStats(t)), parsePSOutput(fixturePS(t)), groups)

	cases := []struct {
		key        string
		cpu        float64
		mem, limit int64
		pids       int64
	}{
		{"apptest/dev", 0.43, mib(4.766) + mib(4.117), 2 * gib(1), 11},
		{"apptest/preview", 0.42, mib(14.05) + mib(3.621), 2 * gib(1), 11},
		{"apptest/beta", 0.42, mib(4.777) + mib(3.371), 2 * gib(1), 11},
		{"mcp-shop/dev", 0.39, mib(4.797) + mib(3.863), 2 * gib(1), 11},
		{"p9shop/beta", 0, mib(4.758) + kib(360), 2 * gib(1), 6},
		{"fulltest3/dev", 0.42, mib(4.777) + mib(4.125), 2 * gib(1), 11},
		{"fulltest3/preview", 0.43, mib(4.836) + mib(4.113), 2 * gib(1), 11},
		{"fulltest3/beta", 0.42, mib(4.812) + mib(3.367), 2 * gib(1), 11},
		{"shop/dev", 0.44, mib(4.781) + mib(15.43), 2 * gib(1), 11},
		{"sd2fix/preview", 0, kib(364), gib(4), 1},
		{"sd2fix/dev@feature-x", 0, kib(376), gib(4), 1},
	}
	if len(sums) != len(cases) {
		t.Errorf("%d groups with containers, want %d (the three unlabelled spike containers belong to nobody): %v", len(sums), len(cases), sums)
	}
	for _, c := range cases {
		got, ok := sums[c.key]
		if !ok {
			t.Errorf("no sum for %s", c.key)
			continue
		}
		if got.CPU != c.cpu || got.MemBytes != c.mem || got.MemLimit != c.limit || got.Pids != c.pids {
			t.Errorf("%s = cpu %v mem %d limit %d pids %d; want cpu %v mem %d limit %d pids %d",
				c.key, got.CPU, got.MemBytes, got.MemLimit, got.Pids, c.cpu, c.mem, c.limit, c.pids)
		}
	}
	// The loaded spike containers carry no compose label: nobody gets them.
	if _, ok := sums[""]; ok {
		t.Error("an empty key must not exist")
	}
}

// Assignment over the compose label including the branch slug and both
// blue-green slots: the base project and both slot projects of one
// environment land on the same metrics key.
func TestAssignStatsBranchAndSlots(t *testing.T) {
	env := store.Environment{Project: "web", Kind: "dev", Branch: "feature/x"}
	// BaseProjectName: aiploy-web-dev-br-feature-x (slug of feature/x).
	groups := candidateProjects(env)
	want := map[string]string{
		"aiploy-web-dev-br-feature-x":   "web/dev@feature/x",
		"aiploy-web-dev-br-feature-x-a": "web/dev@feature/x",
		"aiploy-web-dev-br-feature-x-b": "web/dev@feature/x",
	}
	for label, key := range want {
		if groups[label] != key {
			t.Errorf("candidate %s = %q, want %q", label, groups[label], key)
		}
	}
	if len(groups) != 3 {
		t.Errorf("%d candidates, want 3", len(groups))
	}
	stats := []containerStat{
		{ID: fullID("a"), CPU: 1, MemBytes: 100, MemLimit: 1000, Pids: 2},
		{ID: fullID("b"), CPU: 2, MemBytes: 200, MemLimit: 1000, Pids: 3},
		{ID: fullID("c"), CPU: 4, MemBytes: 400, MemLimit: 4000, Pids: 5},
	}
	labels := map[string]string{
		fullID("a"): "aiploy-web-dev-br-feature-x",
		fullID("b"): "aiploy-web-dev-br-feature-x-a",
		fullID("c"): "aiploy-something-else", // no candidate: ignored
	}
	sums := AssignStats(stats, labels, groups)
	got := sums["web/dev@feature/x"]
	if got.CPU != 3 || got.MemBytes != 300 || got.MemLimit != 2000 || got.Pids != 5 {
		t.Errorf("branch env sum = %+v, want cpu 3 mem 300 limit 2000 pids 5", got)
	}
	if len(sums) != 1 {
		t.Errorf("%d groups, want 1 (the foreign label is ignored)", len(sums))
	}
	// A default environment: base, slot a and slot b are three candidates
	// for one key.
	groups = candidateProjects(store.Environment{Project: "web", Kind: "beta", Branch: ""})
	if groups["aiploy-web-beta"] != "web/beta" || groups["aiploy-web-beta-a"] != "web/beta" || groups["aiploy-web-beta-b"] != "web/beta" {
		t.Errorf("slot candidates wrong: %v", groups)
	}
}

// TestParseRejectsNonFiniteAndNegative: a NaN or negative docker value
// must drop the record, never poison the sums (JSON encoding of
// /metrics/now would fail mid-response).
func TestParseRejectsNonFiniteAndNegative(t *testing.T) {
	for _, s := range []string{"NaN%", "Inf%", "-Inf%", "-1%", "-0.5%"} {
		if v, ok := parsePercent(s); ok {
			t.Errorf("parsePercent(%q) = %v, want rejected", s, v)
		}
	}
	for _, s := range []string{"-3", "-1"} {
		if v, ok := parseCount(s); ok {
			t.Errorf("parseCount(%q) = %d, want rejected", s, v)
		}
	}
	if v, ok := parsePercent("0.00%"); !ok || v != 0 {
		t.Errorf("parsePercent(0%%) = %v %v", v, ok)
	}
}
