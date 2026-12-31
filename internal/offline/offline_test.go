// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: GPL-2.0-only

package offline

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	gf "github.com/scanoss/reach/graphfrag"

	pr "github.com/scanoss/reach/cryptoreach"
	"github.com/scanoss/reach/cryptoreach/schema"
)

// fakeMiner mines a one-function component whose report holds one asset,
// with the absolute paths crypto-finder writes for a scanned directory.
type fakeMiner struct {
	mu        sync.Mutex
	mined     []string
	annotated int
	typeJARs  [][]string
}

func (m *fakeMiner) Mine(_ context.Context, dir string, typeJARs []string) ([]byte, []byte, error) {
	m.mu.Lock()
	m.mined = append(m.mined, dir)
	m.typeJARs = append(m.typeJARs, typeJARs)
	m.mu.Unlock()
	file := filepath.Join(dir, "p", "A.java")
	fragment := fmt.Sprintf(`{"schema_version":%q,"scan_metadata":{"root_module":"","rules_version":"r"},"functions":[{"key":"p.(A).f#0","function_name":"p.A.f","file_path":%q,"start_line":1,"end_line":9}],"crypto_annotations":[]}`, gf.SchemaVersion, file)
	return []byte(m.report(file)), []byte(fragment), nil
}

func (m *fakeMiner) report(file string) string {
	return fmt.Sprintf(`{"version":%q,"findings":[{"file_path":%q,"language":"java","cryptographic_assets":[{"finding_id":"f1","match":"Cipher.getInstance(\"AES\")","source":"direct","start_line":3,"end_line":3,"metadata":{"algorithmName":"AES"}}]}]}`, schema.InterimFormatVersion, file)
}

func (m *fakeMiner) Annotate(context.Context, []byte, func(context.Context) (string, error)) ([]byte, []byte, error) {
	m.mu.Lock()
	m.annotated++
	m.mu.Unlock()
	return []byte(fmt.Sprintf(`{"schema_version":%q,"crypto_annotations":[]}`, gf.SchemaVersion)), []byte(m.report("p/A.java")), nil
}

func testDependency(t *testing.T, name string, jars []string, sources error) Dependency {
	t.Helper()
	return Dependency{
		Key:      gf.ComponentKey{Purl: "pkg:maven/g/" + name, Version: "1.0"},
		Module:   "g:" + name,
		TypeJARs: jars,
		SourcesJAR: func(context.Context) (string, error) {
			if sources != nil {
				return "", sources
			}
			return name + "-1.0-sources.jar", nil
		},
	}
}

func testOptions(t *testing.T, cacheDir, rulesetKey string, miner Miner) Options {
	t.Helper()
	cache, err := OpenCache(cacheDir)
	if err != nil {
		t.Fatal(err)
	}
	extracted := t.TempDir()
	return Options{
		Cache: cache, RulesetKey: rulesetKey, RulesVersion: "rules-" + rulesetKey, Miner: miner, Workers: 2,
		Extract: func(_, module, version string) (string, error) {
			dir := filepath.Join(extracted, module, version)
			return dir, os.MkdirAll(dir, 0o750)
		},
	}
}

func writeJAR(t *testing.T, dir, name, content string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// The first run mines, a second run reads the cache, a new ruleset
// re-annotates the cached graph, and a dependency without sources is served
// without data, its message saying why.
func TestPrepareMinesCachesAndReannotates(t *testing.T) {
	cacheDir, jars := t.TempDir(), t.TempDir()
	jar := writeJAR(t, jars, "b-1.0.jar", "b")
	deps := []Dependency{
		testDependency(t, "a", []string{jar}, nil),
		testDependency(t, "nosrc", nil, errors.New("no sources JAR for g:nosrc:1.0")),
	}

	miner := &fakeMiner{}
	got, stats, _ := Prepare(context.Background(), deps, testOptions(t, cacheDir, "k1", miner))
	if stats.Mined != 1 || stats.Unavailable != 1 || stats.Cached != 0 || len(miner.mined) != 1 {
		t.Fatalf("first run %+v, mined %v", stats, miner.mined)
	}
	if len(miner.typeJARs[0]) != 1 || miner.typeJARs[0][0] != jar {
		t.Errorf("mined with type JARs %v, want the dependency's closure", miner.typeJARs)
	}
	a := got[deps[0].Key]
	if a.Fragment == nil || a.Stored == nil || a.Fragment.RulesVersion != "rules-k1" {
		t.Fatalf("mined component %+v", a)
	}
	if path := a.Stored.Findings[0].FilePath; path != "p/A.java" {
		t.Errorf("stored report path %q, want relative to the mined directory", path)
	}
	if fn := a.Fragment.Functions; len(fn) != 1 {
		t.Errorf("graph functions %+v", fn)
	}
	if missing := got[deps[1].Key]; missing.Fragment != nil || missing.Code != pr.InfoNoInfo || !strings.Contains(missing.Message, "no sources JAR") {
		t.Errorf("component without sources %+v", missing)
	}

	again := &fakeMiner{}
	_, stats, _ = Prepare(context.Background(), deps, testOptions(t, cacheDir, "k1", again))
	if stats.Cached != 1 || stats.Mined != 0 || len(again.mined) != 0 || again.annotated != 0 {
		t.Errorf("second run %+v: want the cached dependency read, nothing mined", stats)
	}

	reannotate := &fakeMiner{}
	got, stats, _ = Prepare(context.Background(), deps, testOptions(t, cacheDir, "k2", reannotate))
	if stats.Reannotated != 1 || len(reannotate.mined) != 0 || reannotate.annotated != 1 || got[deps[0].Key].Fragment.RulesVersion != "rules-k2" {
		t.Errorf("new ruleset %+v: want the cached graph re-annotated, not mined", stats)
	}

	// Another closure JAR is another graph: mined again.
	if err := os.WriteFile(jar, []byte("b, rebuilt"), 0o600); err != nil {
		t.Fatal(err)
	}
	rebuilt := &fakeMiner{}
	_, stats, _ = Prepare(context.Background(), deps, testOptions(t, cacheDir, "k1", rebuilt))
	if stats.Mined != 1 || len(rebuilt.mined) != 1 {
		t.Errorf("changed closure JAR %+v: want the dependency mined again", stats)
	}
}

func TestGraphAndRulesetKeys(t *testing.T) {
	base := GraphKey("pkg:maven/g/a", "1", "", []string{"d1", "d2"}, "algo-1", "s-1")
	for name, other := range map[string]string{
		"version":   GraphKey("pkg:maven/g/a", "2", "", []string{"d1", "d2"}, "algo-1", "s-1"),
		"jar order": GraphKey("pkg:maven/g/a", "1", "", []string{"d2", "d1"}, "algo-1", "s-1"),
		"jar":       GraphKey("pkg:maven/g/a", "1", "", []string{"d1"}, "algo-1", "s-1"),
		"algo":      GraphKey("pkg:maven/g/a", "1", "", []string{"d1", "d2"}, "algo-2", "s-1"),
		"sources":   GraphKey("pkg:maven/g/a", "1", "x", []string{"d1", "d2"}, "algo-1", "s-1"),
	} {
		if other == base {
			t.Errorf("%s does not change the graph key", name)
		}
	}

	dir := t.TempDir()
	writeJAR(t, dir, "rule.yaml", "a")
	k1, err := RulesetKey([]string{dir}, nil, []string{"v1"})
	if err != nil {
		t.Fatal(err)
	}
	writeJAR(t, dir, "rule.yaml", "b")
	k2, _ := RulesetKey([]string{dir}, nil, []string{"v1"})
	k3, _ := RulesetKey([]string{dir}, nil, []string{"v2"})
	if k1 == k2 || k2 == k3 {
		t.Errorf("ruleset keys %s %s %s: content and labels must change the key", k1, k2, k3)
	}
}

// The per-run copies a ruleset cache keeps beside its versions
// (.crypto-finder-filtered/<version>/run-*) come and go with the scans that
// made them: they are never part of a hashed rules tree.
func TestRulesetKeySkipsPerRunCopies(t *testing.T) {
	dir := t.TempDir()
	writeJAR(t, dir, "v1/rule.yaml", "a")
	before, err := RulesetKey([]string{dir}, nil, []string{"v1"})
	if err != nil {
		t.Fatal(err)
	}
	writeJAR(t, dir, ".crypto-finder-filtered/v1/run-1/rule.yaml", "b")
	after, err := RulesetKey([]string{dir}, nil, []string{"v1"})
	if err != nil {
		t.Fatal(err)
	}
	if after != before {
		t.Errorf("a per-run copy changed the key: %s, want %s", after, before)
	}
}

func TestRelativePaths(t *testing.T) {
	dir := t.TempDir()
	in := []byte(fmt.Sprintf(`{"findings":[{"file_path":%q,"n":12345678901234567890}],"other":{"file_path":"rel/B.java"}}`, filepath.Join(dir, "p", "A.java")))
	out := string(relativePaths(in, dir))
	if !strings.Contains(out, `"file_path":"p/A.java"`) || !strings.Contains(out, `12345678901234567890`) || !strings.Contains(out, `"file_path":"rel/B.java"`) {
		t.Errorf("rewritten %s", out)
	}
	unchanged := []byte(`{"file_path": "p/A.java"}`)
	if got := relativePaths(unchanged, dir); !bytes.Equal(got, unchanged) {
		t.Errorf("a document with no absolute path must keep its bytes: %s", got)
	}
}

// A budget lets through what fits and holds the rest until it is released.
func TestBudget(t *testing.T) {
	b := newBudget(10)
	if err := b.acquire(context.Background(), 6); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- b.acquire(ctx, 6) }()
	b.release(6)
	if err := <-done; err != nil {
		t.Fatalf("acquire after release: %v", err)
	}
	cancel()
	if err := b.acquire(ctx, 1); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled mine acquired free memory: %v", err)
	}
	if err := b.acquire(ctx, 6); err == nil {
		t.Fatal("acquire beyond the budget with a canceled context must fail")
	}
}

// blockingMiner mines nothing until released, as a call graph build that
// cannot be interrupted.
type blockingMiner struct {
	fakeMiner
	started chan string
	release chan struct{}
	dropped chan struct{}
}

func (m *blockingMiner) ReleaseMiningCache() { close(m.dropped) }

func (m *blockingMiner) Mine(ctx context.Context, dir string, typeJARs []string) ([]byte, []byte, error) {
	m.started <- dir
	<-m.release
	return m.fakeMiner.Mine(ctx, dir, typeJARs)
}

// When the scan's time runs out while a dependency is being mined, Prepare
// fails with the deadline at once, without waiting for that mine, and starts
// no further dependency. The mine under way still fills the cache when it
// finishes, so the next run reads it.
func TestPrepareStopsWhenTheScanTimesOut(t *testing.T) {
	cacheDir := t.TempDir()
	deps := []Dependency{testDependency(t, "a", nil, nil), testDependency(t, "b", nil, nil)}
	miner := &blockingMiner{started: make(chan string, 2), release: make(chan struct{}), dropped: make(chan struct{})}
	opts := testOptions(t, cacheDir, "k1", miner)
	opts.Workers = 1
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	type result struct {
		got map[gf.ComponentKey]pr.Component
		err error
	}
	results := make(chan result, 1)
	go func() {
		got, _, err := Prepare(ctx, deps, opts)
		results <- result{got, err}
	}()
	<-miner.started
	select {
	case r := <-results:
		if r.got != nil || !errors.Is(r.err, context.DeadlineExceeded) {
			t.Fatalf("Prepare = %v, %v; want the deadline's error", r.got, r.err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Prepare waited for the mine under way")
	}
	select {
	case <-miner.dropped:
		t.Fatal("released the index while a miner was still using it")
	default:
	}
	close(miner.release)
	select {
	case <-miner.dropped:
	case <-time.After(10 * time.Second):
		t.Fatal("did not release the index after the last worker stopped")
	}
	got, stats, err := Prepare(context.Background(), deps[:1], testOptions(t, cacheDir, "k1", unusedMiner{t}))
	if err != nil || stats.Cached != 1 || got[deps[0].Key].Fragment == nil {
		t.Errorf("next run %+v, %v: want the dependency read from the cache", stats, err)
	}
	if len(miner.started) != 0 {
		t.Errorf("a dependency was started after the deadline: %s", <-miner.started)
	}
}

// unusedMiner fails the test when it is asked to mine or annotate.
type unusedMiner struct{ t *testing.T }

func (m unusedMiner) Mine(context.Context, string, []string) ([]byte, []byte, error) {
	m.t.Error("a cached dependency was mined again")
	return nil, nil, errors.New("not mined")
}

func (m unusedMiner) Annotate(context.Context, []byte, func(context.Context) (string, error)) ([]byte, []byte, error) {
	m.t.Error("a cached dependency was annotated again")
	return nil, nil, errors.New("not annotated")
}

func TestNuGetGraphKeyExcludesLegacyJavaGraphs(t *testing.T) {
	// The old miner stored Java graphs under NuGet coordinates.
	const legacy = "03ecb390d7e74dc5eb487e5a7de2f3a3eff917595cf7165f22e27c3b00507a4a"
	if GraphKey("pkg:nuget/Example", "1", "", nil, "algo-1", "s-1") == legacy {
		t.Fatal("NuGet can reuse a graph mined as Java")
	}
}

func TestLargeSourceReservesBudget(t *testing.T) {
	for _, ext := range []string{"go", "java", "py", "pyi", "js", "jsx", "cjs", "mjs", "ts", "tsx", "cts", "mts", "rs", "rb", "cs", "CS"} {
		t.Run(ext, func(t *testing.T) {
			dir := t.TempDir()
			path := writeJAR(t, dir, "sdk/client."+ext, "")
			if err := os.Truncate(path, 128<<20); err != nil {
				t.Fatal(err)
			}
			const budget = 12 << 30
			if got := MemoryEstimate(dir); got < budget {
				t.Fatalf("large dependency should run alone under a %d-byte budget, estimated %d", budget, got)
			}
		})
	}
}

func TestMemoryEstimateMixedSources(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"a.go", "b.java", "data.bin"} {
		if err := os.Truncate(writeJAR(t, dir, name, ""), 1<<20); err != nil {
			t.Fatal(err)
		}
	}
	if got := MemoryEstimate(dir); got != 2<<20*bytesPerSourceByte {
		t.Fatalf("expected only Go and Java source sizes to count, got %d", got)
	}
}

func TestAnnotationSectionsPreserveRoutes(t *testing.T) {
	key := gf.ComponentKey{Purl: "pkg:golang/example.org/sdk", Version: "v1.0.0"}
	const functions = `"functions":[{"key":"entry"},{"key":"target"}]`
	const annotation = `"crypto_annotations":[{"finding_id":"f"}],"supporting_calls":[{"function_key":"target"}],"crypto_entry_points":[{"function_key":"entry","reachable_findings":[{"finding_id":"f","chain_depth":2,"route":[0,1]}]}]`
	graph := []byte(`{` + functions + `}`)
	full := []byte(`{` + functions + `,"external_calls":[{"target_key":"external"}],` + annotation + `}`)
	frag, err := gf.DecodeFragment(key, full)
	if err != nil {
		t.Fatal(err)
	}
	want, err := json.Marshal(cryptoSections{frag.CryptoOperations, frag.SupportingCalls, frag.CryptoEntryPoints})
	if err != nil {
		t.Fatal(err)
	}
	for _, input := range [][]byte{full, []byte(`{` + annotation + `}`)} {
		got, err := annotationSections(key, input, graph)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("annotation sections = %s, %v, want %s", got, err, want)
		}
	}
}

func TestRelativePathsPreservesUnrelatedBytes(t *testing.T) {
	dir := t.TempDir()
	path, err := json.Marshal(filepath.Join(dir, `a"b.go`))
	if err != nil {
		t.Fatal(err)
	}
	const doc = `[{"text":"\": \\" , "file\u005fpath" : %s, "x":1e+07}, {"file_path":{"file_path":%s}}, "file_path",%s]`
	input := []byte(fmt.Sprintf(doc, path, path, path))
	want := fmt.Sprintf(doc, `"a\"b.go"`, `"a\"b.go"`, path)
	if got := relativePaths(input, dir); string(got) != want {
		t.Fatalf("got %s, want %s", got, want)
	}
	broken := []byte(fmt.Sprintf(`{"file_path":%s} trailing`, path))
	if got := relativePaths(bytes.Clone(broken), dir); !bytes.Equal(got, broken) {
		t.Fatalf("modified invalid JSON: %s", got)
	}
}

func BenchmarkRelativePaths(b *testing.B) {
	dir := b.TempDir()
	row := fmt.Sprintf(`{"file_path":%q,"calls":[{"line":42,"name":"fn","args":[1,2,3]}]}`, filepath.Join(dir, "src", "demo.go"))
	raw := []byte("[" + strings.Repeat(row+",", 4095) + row + "]")
	buf := make([]byte, len(raw))
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		copy(buf, raw)
		got := relativePaths(buf, dir)
		if bytes.Count(got, []byte(`"src/demo.go"`)) != 4096 {
			b.Fatal("path rewrite failed")
		}
	}
}

func TestPrepareColdWarmAndReannotated(t *testing.T) {
	cache := t.TempDir()
	ecosystems := []string{"golang", "pypi", "npm", "cargo", "gem", "nuget", "maven"}
	deps := make([]Dependency, 0, len(ecosystems))
	for _, name := range ecosystems {
		dir := t.TempDir()
		deps = append(deps, Dependency{
			Key:        gf.ComponentKey{Purl: "pkg:" + name + "/example", Version: "v1.0.0"},
			Module:     name,
			SourcesDir: func(context.Context) (string, error) { return dir, nil },
		})
	}
	for _, tc := range []struct {
		rules string
		want  Stats
	}{
		{"one", Stats{Mined: len(deps)}},
		{"one", Stats{Cached: len(deps)}},
		{"two", Stats{Reannotated: len(deps)}},
	} {
		miner := &fakeMiner{}
		opts := testOptions(t, cache, tc.rules, miner)
		got, stats, err := Prepare(t.Context(), deps, opts)
		stats.Mining = 0
		if err != nil || stats != tc.want || len(miner.mined) != tc.want.Mined || miner.annotated != tc.want.Reannotated {
			t.Fatalf("got %+v, %v, want %+v", stats, err, tc.want)
		}
		for _, dep := range deps {
			comp := got[dep.Key]
			if comp.Fragment == nil || comp.Fragment.RulesVersion != opts.RulesVersion || len(comp.Fragment.Functions) != 1 || comp.Stored == nil || comp.Stored.Findings[0].FilePath != "p/A.java" {
				t.Fatalf("incomplete component %v: %+v", dep.Key, comp)
			}
		}
	}
}

func TestRelativePathsExpansion(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, strings.Repeat("<", 100)+".go")
	raw := []byte(fmt.Sprintf(`{"file_path":%q,"extra":"intact","nested":{"file_path":%q}}`, path, path))
	var got struct {
		Path   string `json:"file_path"`
		Extra  string
		Nested map[string]string
	}
	err := json.Unmarshal(relativePaths(raw, dir), &got)
	if err != nil || got.Path != filepath.Base(path) || got.Nested["file_path"] != got.Path || got.Extra != "intact" {
		t.Fatalf("expanded path: %+v, %v", got, err)
	}
}

func TestStagedGraphRecovery(t *testing.T) {
	dir := t.TempDir()
	dep := Dependency{
		Key:        gf.ComponentKey{Purl: "pkg:golang/example.org/sdk", Version: "v1.0.0"},
		Module:     "sdk",
		SourcesDir: func(context.Context) (string, error) { return dir, nil },
	}
	miner := &fakeMiner{}
	opts := testOptions(t, t.TempDir(), "one", miner)
	opts.MemoryBudget = minMiningBytes
	p := preparer{opts: opts, budget: newBudget(opts.MemoryBudget)}
	key, err := p.graphKey(dep)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []outcome{mined, fromCache} {
		comp, how := p.prepare(t.Context(), dep, key, true)
		if how != want || comp.Fragment != nil || comp.Stored != nil || p.budget.free != opts.MemoryBudget {
			t.Fatalf("stage %d: unexpected retained component or reservation: %+v, %d", want, comp, how)
		}
	}
	// A concurrent cache cleanup must not drop the dependency.
	if err := os.Remove(opts.Cache.graphPath(key)); err != nil {
		t.Fatal(err)
	}
	comp, how := p.prepare(t.Context(), dep, key, false)
	if how != mined || comp.Fragment == nil || comp.Stored == nil {
		t.Fatalf("recovery: %+v, %d", comp, how)
	}

	// A cache directory that cannot be created must leave the result in memory.
	opts.Cache.dir = writeJAR(t, t.TempDir(), "regular-file", "")
	comp, how = p.prepare(t.Context(), dep, key, true)
	if how != mined || comp.Fragment == nil || comp.Stored == nil {
		t.Fatalf("write failure: %+v, %d", comp, how)
	}
}

func TestPrepareResolvesSnapshotOnlyOncePerKey(t *testing.T) {
	jar := writeJAR(t, t.TempDir(), "src.jar", "sources")
	dep := testDependency(t, "snapshot", nil, nil)
	dep.Key.Version = "1.0-SNAPSHOT"
	calls := 0
	dep.SourcesJAR = func(context.Context) (string, error) {
		calls++
		return jar, nil
	}
	opts := testOptions(t, t.TempDir(), "one", &fakeMiner{})
	deps := []Dependency{dep, testDependency(t, "other", nil, nil)}
	_, _, err := Prepare(t.Context(), deps, opts)
	if err != nil {
		t.Fatal(err)
	}
	calls = 0
	_, stats, err := Prepare(t.Context(), deps, opts)
	if err != nil || stats.Cached != 2 || calls != 1 {
		t.Fatalf("warm cache: %+v, %v, source queries %d, want 1", stats, err, calls)
	}
}

// Both workers must reach the expensive operation before either may finish.
type barrierMiner struct {
	fakeMiner
	muBarrier sync.Mutex
	arrived   int
	ready     chan struct{}
}

func (m *barrierMiner) wait(ctx context.Context) error {
	m.muBarrier.Lock()
	m.arrived++
	if m.arrived == 2 {
		close(m.ready)
	}
	m.muBarrier.Unlock()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-m.ready:
		return nil
	}
}

func (m *barrierMiner) Annotate(ctx context.Context, graph []byte, sources func(context.Context) (string, error)) ([]byte, []byte, error) {
	if err := m.wait(ctx); err != nil {
		return nil, nil, err
	}
	return m.fakeMiner.Annotate(ctx, graph, sources)
}

func (m *barrierMiner) Mine(ctx context.Context, dir string, jars []string) ([]byte, []byte, error) {
	if err := m.wait(ctx); err != nil {
		return nil, nil, err
	}
	return m.fakeMiner.Mine(ctx, dir, jars)
}

func TestStagedWorkUsesWorkers(t *testing.T) {
	for _, fault := range []string{"new rules", "missing annotation", "corrupt graph"} {
		t.Run(fault, func(t *testing.T) {
			deps := []Dependency{testDependency(t, "a", nil, nil), testDependency(t, "b", nil, nil)}
			opts := testOptions(t, t.TempDir(), "one", &fakeMiner{})
			opts.MemoryBudget = 2 * minMiningBytes
			if _, stats, err := Prepare(t.Context(), deps, opts); err != nil || stats.Mined != 2 {
				t.Fatalf("prime cache: %+v, %v", stats, err)
			}
			p := &preparer{opts: opts}
			for _, dep := range deps {
				key, err := p.graphKey(dep)
				if err != nil {
					t.Fatal(err)
				}
				switch fault {
				case "new rules":
					opts.RulesetKey = "two"
				case "missing annotation":
					if err := os.Remove(filepath.Join(opts.Cache.rulesDir(key, "one"), annotationFile)); err != nil {
						t.Fatal(err)
					}
				case "corrupt graph":
					if err := os.WriteFile(opts.Cache.graphPath(key), []byte("damaged"), 0o600); err != nil {
						t.Fatal(err)
					}
				}
			}
			opts.Miner = &barrierMiner{ready: make(chan struct{})}
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			out, stats, err := Prepare(ctx, deps, opts)
			if err != nil || len(out) != 2 || stats.Mined+stats.Reannotated != 2 {
				t.Fatalf("work did not overlap: %+v, %v", stats, err)
			}
			if (stats.Mined == 2) != (fault == "corrupt graph") {
				t.Fatalf("unexpected recovery: %+v", stats)
			}
		})
	}
}

// The hook runs after both miners finish and before a staged graph is read.
// Simulate eviction at that boundary. Recovery must still be able to mine.
type evictingMiner struct {
	fakeMiner
	cache      *Cache
	key        string
	releasedAt int
	err        error
}

func (m *evictingMiner) ReleaseMiningCache() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.releasedAt = len(m.mined)
	m.err = os.Remove(m.cache.graphPath(m.key))
}

func TestReleaseMiningCacheBeforeStagedLoad(t *testing.T) {
	deps := []Dependency{testDependency(t, "a", nil, nil), testDependency(t, "b", nil, nil)}
	miner := &evictingMiner{}
	opts := testOptions(t, t.TempDir(), "one", miner)
	miner.cache = opts.Cache
	p := preparer{opts: opts}
	key, err := p.graphKey(deps[0])
	if err != nil {
		t.Fatal(err)
	}
	miner.key = key
	loaded, stats, err := Prepare(t.Context(), deps, opts)
	if err != nil || miner.err != nil || miner.releasedAt != 2 || len(miner.mined) != 3 || stats.Mined != 2 {
		t.Fatalf("release after %d mines, %d total, %v, stats %+v, prepare %v", miner.releasedAt, len(miner.mined), miner.err, stats, err)
	}
	for _, dep := range deps {
		if loaded[dep.Key].Fragment == nil {
			t.Fatalf("missing graph after eviction for %v", dep.Key)
		}
	}
}

func TestLoadLargestFirst(t *testing.T) {
	opts := testOptions(t, t.TempDir(), "one", &fakeMiner{})
	for _, key := range []string{"small", "large", "tie"} {
		path := opts.Cache.graphPath(key)
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		payload := "x"
		if key == "large" {
			payload = "longer"
		}
		if err := os.WriteFile(path, []byte(payload), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	staged := []stagedGraph{{key: "evicted"}, {key: "small"}, {key: "large"}, {key: "tie"}}
	loadLargestFirst(opts.Cache, staged)
	for i, want := range []string{"large", "small", "tie", "evicted"} {
		if staged[i].key != want {
			t.Fatalf("entry %d = %s, want %s", i, staged[i].key, want)
		}
	}
}
