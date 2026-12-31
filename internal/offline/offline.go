// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: GPL-2.0-only

// Package offline makes a project's pinned dependencies available to the
// application reachability stitch without the SCANOSS API: each dependency is
// mined the way the SCANOSS miner mines it (a typed cards scan of its
// sources, with the compiled JARs of its own closure as type-only packages,
// exporting its graph fragment and findings report; a Python distribution
// from the files its environment installed), kept in a local
// content-addressed cache, and loaded as the API loads a stored component.
// The caller then runs reach/cryptoreach over them, the code the API runs.
package offline

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/rs/zerolog/log"
	gf "github.com/scanoss/reach/graphfrag"

	pr "github.com/scanoss/reach/cryptoreach"

	"github.com/scanoss/crypto-finder/internal/utils"
)

// Dependency is one pinned dependency of the closure.
type Dependency struct {
	// Key is the dependency as the project request pins it: its canonical
	// versionless purl and its version.
	Key gf.ComponentKey
	// Module is its coordinate, group:artifact for Maven.
	Module string
	// SourcesJAR returns its sources JAR, fetching it if the build tool can.
	SourcesJAR func(ctx context.Context) (string, error)
	// SourcesDir, when set, returns the directory of its sources instead
	// (a Python distribution's installed files): no JAR, no extraction.
	SourcesDir func(ctx context.Context) (string, error)
	// SourcesDigest, when set, keys its graph by the content of its sources
	// as well as its version (a Python distribution's RECORD): an installed
	// distribution is whatever its environment holds, not only its release.
	SourcesDigest string
	// TypeJARs are the compiled JARs of its own dependency closure, the
	// type-only packages its graph is typed with, in index order.
	TypeJARs []string
	// SizeHint orders the work: larger dependencies are prepared first, so
	// the longest mine does not start last (its compiled JAR's size will do).
	SizeHint int64
}

// Miner runs crypto-finder's scan of one component, the miner's path, in
// process. A miner dedicated to one Prepare call may additionally
// implement ReleaseMiningCache() to discard scratch data between mining
// and loading. It must still be able to recover an evicted entry.
type Miner interface {
	// Mine scans the sources in dir, typed by typeJARs, and returns what the
	// miner's crypto-finder run writes: the findings report (--output) and
	// the graph fragment (--export-graph-fragment). The caller owns both
	// returned buffers and may normalize paths in place.
	Mine(ctx context.Context, dir string, typeJARs []string) (findings, fragment []byte, err error)
	// Annotate re-detects a structural graph with the scan's ruleset
	// (crypto-finder annotate --findings-output) and returns the annotation
	// and the findings report. sources returns the component's sources for
	// a miner whose annotation reads them (--source); others match the
	// graph alone and never call it.
	Annotate(ctx context.Context, structural []byte, sources func(context.Context) (string, error)) (annotation, findings []byte, err error)
}

// Options configure Prepare.
type Options struct {
	Cache *Cache
	// RulesetKey identifies the scan's ruleset (RulesetKey).
	RulesetKey string
	// RulesVersion names the ruleset in the response.
	RulesVersion string
	Miner        Miner
	// Extract unpacks a sources JAR and returns the directory to mine.
	Extract func(jar, module, version string) (string, error)
	// MemoryBudget bounds the memory the dependencies mined at once may take,
	// in bytes, as estimated from their sources (MemoryEstimate). Zero means
	// DefaultMemoryBudget.
	MemoryBudget int64
	// Workers bounds the dependencies prepared at once; zero means
	// GOMAXPROCS.
	Workers int
}

// DefaultMemoryBudget is the memory budget of mining when none is set.
const DefaultMemoryBudget int64 = 5 << 30

// Stats counts how each dependency was prepared.
type Stats struct {
	Cached      int
	Reannotated int
	Mined       int
	Unavailable int
	// Mining is the time spent mining and re-annotating, summed over
	// dependencies.
	Mining time.Duration
}

// count adds one dependency prepared as how, in took.
func (s *Stats) count(how outcome, took time.Duration) {
	switch how {
	case fromCache:
		s.Cached++
	case reannotated:
		s.Reannotated++
		s.Mining += took
	case mined:
		s.Mined++
		s.Mining += took
	case unavailable:
		s.Unavailable++
	}
}

// outcome is how one dependency was prepared.
type outcome int

const (
	fromCache outcome = iota
	reannotated
	mined
	unavailable
)

type stagedGraph struct {
	dep        Dependency
	key        string
	how        outcome
	elapsed    time.Duration
	compressed int64
}

// loadLargestFirst puts the biggest transient decode buffers before most
// of the retained fragments. Compressed size is a hint. An evicted entry
// stays in the queue for the usual load and recovery path.
func loadLargestFirst(cache *Cache, staged []stagedGraph) {
	for i := range staged {
		if info, err := os.Stat(cache.graphPath(staged[i].key)); err == nil {
			staged[i].compressed = info.Size()
		}
	}
	slices.SortStableFunc(staged, func(a, b stagedGraph) int { return cmp.Compare(b.compressed, a.compressed) })
}

// Prepare makes every dependency a appreach.Component: from the cache,
// by re-annotating a cached graph with a new ruleset, or by mining its
// sources. A dependency that cannot be mined (no sources JAR, a failed scan)
// gets a component without a graph whose message says why; it is served as
// a dependency without reachability data, as the API serves one it never
// mined.
//
// When ctx ends first, Prepare returns its error at once: no further
// dependency is started, and the mines under way are left to finish on their
// own, since building a call graph cannot be interrupted. What each one mines
// is still cached when it finishes, while the process runs.
func Prepare(ctx context.Context, deps []Dependency, opts Options) (map[gf.ComponentKey]pr.Component, Stats, error) {
	if opts.MemoryBudget <= 0 {
		opts.MemoryBudget = DefaultMemoryBudget
	}
	workers := opts.Workers
	if workers <= 0 {
		workers = runtime.GOMAXPROCS(0)
	}
	p := &preparer{opts: opts, budget: newBudget(opts.MemoryBudget), digests: map[string]string{}}

	out := make(map[gf.ComponentKey]pr.Component, len(deps))
	var stats Stats
	prepared := 0
	var mu sync.Mutex
	var staged []stagedGraph
	record := func(dep Dependency, comp pr.Component, how outcome, elapsed time.Duration) {
		mu.Lock()
		defer mu.Unlock()
		out[dep.Key] = comp
		prepared++
		stats.count(how, elapsed)
	}
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		order := slices.Clone(deps)
		slices.SortStableFunc(order, func(a, b Dependency) int { return cmp.Compare(b.SizeHint, a.SizeHint) })
		prepareParallel(ctx, order, workers, func(dep Dependency) {
			started := time.Now()
			key, err := p.graphKey(dep)
			if err != nil {
				record(dep, noData(dep, "offline: cannot key %s@%s: %v", dep.Module, dep.Key.Version, err), unavailable, 0)
				return
			}
			stage := len(deps) > 1
			comp, how := p.prepare(ctx, dep, key, stage)
			elapsed := time.Since(started)
			if stage && comp.Fragment == nil && how != unavailable {
				mu.Lock()
				staged = append(staged, stagedGraph{dep: dep, key: key, how: how, elapsed: elapsed})
				mu.Unlock()
				return
			}
			record(dep, comp, how, elapsed)
		})
		// All mining workers have stopped. Release shared indexes before
		// allocating the decoded closure, even when cancellation lets the
		// caller return while workers are still finishing.
		if m, ok := opts.Miner.(interface{ ReleaseMiningCache() }); ok {
			m.ReleaseMiningCache()
		}
		if ctx.Err() != nil {
			return
		}
		p.loadStaged(ctx, staged, workers, record)
	}()
	select {
	case <-finished:
	case <-ctx.Done():
	}
	mu.Lock()
	defer mu.Unlock()
	if err := ctx.Err(); err != nil && prepared < len(deps) {
		return nil, stats, fmt.Errorf("offline: %d of %d dependencies prepared: %w", prepared, len(deps), err)
	}
	return out, stats, nil
}

// prepareParallel waits for all active miners before the load pass begins.
func prepareParallel[T any](ctx context.Context, order []T, workers int, prepare func(T)) {
	next := make(chan T)
	var wg sync.WaitGroup
	for range min(workers, len(order)) {
		wg.Go(func() {
			for dep := range next {
				if ctx.Err() != nil {
					return
				}
				prepare(dep)
			}
		})
	}
	defer wg.Wait()
	defer close(next)
	for _, dep := range order {
		select {
		case next <- dep:
		case <-ctx.Done():
			return
		}
	}
}

type preparer struct {
	opts    Options
	budget  *budget
	mu      sync.Mutex
	digests map[string]string
}

func noData(dep Dependency, format string, args ...any) pr.Component {
	msg := fmt.Sprintf(format, args...)
	log.Warn().Str("dependency", dep.Module+"@"+dep.Key.Version).Msg("Offline: " + msg)
	return pr.Component{Code: pr.InfoNoInfo, Message: msg}
}

// loadStaged starts only after the mining workers have drained.
func (p *preparer) loadStaged(ctx context.Context, staged []stagedGraph, workers int, record func(Dependency, pr.Component, outcome, time.Duration)) {
	// Keep decoded graphs out of the miners' working set. Load one
	// at a time so decompression and decoding buffers do not overlap.
	loadLargestFirst(p.opts.Cache, staged)
	var retry []stagedGraph
	for _, item := range staged {
		if ctx.Err() != nil {
			return
		}
		started := time.Now()
		comp, ok := p.load(item.dep, item.key)
		item.elapsed += time.Since(started)
		if !ok {
			retry = append(retry, item)
			continue
		}
		record(item.dep, comp, item.how, item.elapsed)
	}
	// Cache cleanup or corruption can require a fresh annotation or
	// source scan. Use the same workers and budget for recovery.
	prepareParallel(ctx, retry, workers, func(item stagedGraph) {
		started := time.Now()
		comp, how := p.prepare(ctx, item.dep, item.key, false)
		record(item.dep, comp, how, item.elapsed+time.Since(started))
	})
}

// load only assembles completed cache entries. Never run a miner in the
// sequential pass.
func (p *preparer) load(dep Dependency, key string) (pr.Component, bool) {
	graph, ok := p.opts.Cache.Graph(key)
	if !ok {
		return pr.Component{}, false
	}
	sections, findings, ok := p.opts.Cache.Annotation(key, p.opts.RulesetKey)
	if !ok {
		return pr.Component{}, false
	}
	comp, err := p.component(dep, graph, sections, findings)
	return comp, err == nil
}

// With stage set, a successful cache write or an existing complete entry
// returns an empty component for the load pass.
func (p *preparer) prepare(ctx context.Context, dep Dependency, graphKey string, stage bool) (pr.Component, outcome) {
	cache := p.opts.Cache
	info, err := os.Stat(cache.graphPath(graphKey))
	if err != nil || !info.Mode().IsRegular() {
		return p.mine(ctx, dep, graphKey, stage)
	}
	if stage {
		if cache.hasAnnotation(graphKey, p.opts.RulesetKey) {
			return pr.Component{}, fromCache
		}
	} else if comp, ok := p.load(dep, graphKey); ok {
		return comp, fromCache
	}
	comp, err := p.reannotate(ctx, dep, graphKey, info.Size(), stage)
	if err == nil {
		return comp, reannotated
	}
	if ctx.Err() != nil {
		return noData(dep, "offline: %v", ctx.Err()), unavailable
	}
	log.Warn().Err(err).Str("dependency", dep.Module+"@"+dep.Key.Version).Msg("Offline: re-annotating the cached graph failed; mining the sources again")
	return p.mine(ctx, dep, graphKey, stage)
}

func (p *preparer) reannotate(ctx context.Context, dep Dependency, graphKey string, compressedSize int64, stage bool) (pr.Component, error) {
	// Source files need not be available on a cache hit. Use the compressed
	// graph size as a proxy to reserve space before decompressing it.
	weight := min(max(compressedSize*bytesPerSourceByte, minMiningBytes), p.opts.MemoryBudget)
	if err := p.budget.acquire(ctx, weight); err != nil {
		return pr.Component{}, fmt.Errorf("offline: reserve annotation memory: %w", err)
	}
	defer p.budget.release(weight)
	graph, ok := p.opts.Cache.Graph(graphKey)
	if !ok {
		return pr.Component{}, fmt.Errorf("offline: cannot read cached graph")
	}
	annotation, findings, err := p.opts.Miner.Annotate(ctx, graph, func(ctx context.Context) (string, error) { return p.sources(ctx, dep) })
	if err != nil {
		return pr.Component{}, err
	}
	sections, err := annotationSections(dep.Key, annotation, graph)
	if err != nil {
		return pr.Component{}, err
	}
	if err := p.opts.Cache.PutAnnotation(graphKey, p.opts.RulesetKey, sections, findings); err != nil {
		log.Warn().Err(err).Msg("Offline: could not cache an annotation")
	} else if stage {
		return pr.Component{}, nil
	}
	return p.component(dep, graph, sections, findings)
}

func (p *preparer) mine(ctx context.Context, dep Dependency, graphKey string, stage bool) (pr.Component, outcome) {
	cache := p.opts.Cache
	dir, err := p.sources(ctx, dep)
	if err != nil {
		return noData(dep, "offline: %v; the dependency is not mined", err), unavailable
	}
	weight := min(MemoryEstimate(dir), p.opts.MemoryBudget)
	if err := p.budget.acquire(ctx, weight); err != nil {
		return noData(dep, "offline: %v", err), unavailable
	}
	// Export conversion and cache writes still hold the mined graph.
	defer p.budget.release(weight)
	started := time.Now()
	findings, fragment, err := p.opts.Miner.Mine(ctx, dir, dep.TypeJARs)
	if err != nil {
		return noData(dep, "offline: mining %s@%s failed: %v", dep.Module, dep.Key.Version, err), unavailable
	}
	log.Debug().Str("dependency", dep.Module+"@"+dep.Key.Version).Int("type_jars", len(dep.TypeJARs)).
		Dur("duration", time.Since(started)).Msg("Offline: mined")
	findings, fragment = relativePaths(findings, dir), relativePaths(fragment, dir)
	graph, err := gf.StructuralExport(fragment)
	if err != nil {
		return noData(dep, "offline: %s@%s: %v", dep.Module, dep.Key.Version, err), unavailable
	}
	sections, err := annotationSections(dep.Key, fragment, graph)
	if err != nil {
		return noData(dep, "offline: %s@%s: %v", dep.Module, dep.Key.Version, err), unavailable
	}
	if err := cache.PutGraph(graphKey, graph, GraphMeta{Purl: dep.Key.Purl, Version: dep.Key.Version, Module: dep.Module, TypeJARs: dep.TypeJARs}); err != nil {
		log.Warn().Err(err).Msg("Offline: could not cache a graph")
	} else if err := cache.PutAnnotation(graphKey, p.opts.RulesetKey, sections, findings); err != nil {
		log.Warn().Err(err).Msg("Offline: could not cache an annotation")
	} else if stage {
		return pr.Component{}, mined
	}
	comp, err := p.component(dep, graph, sections, findings)
	if err != nil {
		return noData(dep, "offline: %s@%s: %v", dep.Module, dep.Key.Version, err), unavailable
	}
	return comp, mined
}

// sources returns the directory to mine dep from: its sources directory, or
// its sources JAR extracted.
func (p *preparer) sources(ctx context.Context, dep Dependency) (string, error) {
	if dep.SourcesDir != nil {
		return dep.SourcesDir(ctx)
	}
	jar, err := dep.SourcesJAR(ctx)
	if err != nil {
		return "", err
	}
	dir, err := p.opts.Extract(jar, dep.Module, dep.Key.Version)
	if err != nil {
		return "", fmt.Errorf("extracting %s: %w", filepath.Base(jar), err)
	}
	return dir, nil
}

// cryptoSections is a component's crypto annotation as the API stores it.
type cryptoSections struct {
	CryptoOperations  []gf.CryptoOperation  `json:"crypto_operations,omitempty"`
	SupportingCalls   []gf.SupportingCall   `json:"supporting_calls,omitempty"`
	CryptoEntryPoints []gf.CryptoEntryPoint `json:"crypto_entry_points,omitempty"`
}

// annotationSections needs function keys for indexed routes. Skip the edges,
// call anchors and other structural data already handled by DecodeProducerGraph.
func annotationSections(key gf.ComponentKey, annotation, graph []byte) ([]byte, error) {
	var doc struct {
		Functions         []gf.GraphFragmentFunction         `json:"functions"`
		CryptoAnnotations []gf.GraphFragmentCryptoOp         `json:"crypto_annotations"`
		SupportingCalls   []gf.GraphFragmentSupporting       `json:"supporting_calls"`
		CryptoEntryPoints []gf.GraphFragmentCryptoEntryPoint `json:"crypto_entry_points"`
	}
	if err := json.Unmarshal(annotation, &doc); err != nil {
		return nil, fmt.Errorf("decode annotation: %w", err)
	}
	export := gf.GraphFragmentExport{
		Functions:         doc.Functions,
		CryptoAnnotations: doc.CryptoAnnotations,
		SupportingCalls:   doc.SupportingCalls,
		CryptoEntryPoints: doc.CryptoEntryPoints,
	}
	// Re-annotation can omit the functions already present in the cached graph.
	if len(export.Functions) == 0 && len(export.CryptoEntryPoints) > 0 {
		var structural struct {
			Functions []gf.GraphFragmentFunction `json:"functions"`
		}
		if err := json.Unmarshal(graph, &structural); err != nil {
			return nil, fmt.Errorf("decode graph functions: %w", err)
		}
		export.Functions = structural.Functions
	}
	frag := export.ToFragment(key)
	return json.Marshal(cryptoSections{frag.CryptoOperations, frag.SupportingCalls, frag.CryptoEntryPoints})
}

// component builds the dependency as the API loads a stored one: the
// structural graph, the annotation's crypto sections, the findings report.
func (p *preparer) component(dep Dependency, graph, sections, findings []byte) (pr.Component, error) {
	frag, err := pr.DecodeProducerGraph(dep.Key, graph)
	if err != nil {
		return pr.Component{}, err
	}
	var ann cryptoSections
	if err := json.Unmarshal(sections, &ann); err != nil {
		return pr.Component{}, fmt.Errorf("decode annotation: %w", err)
	}
	frag.CryptoOperations, frag.SupportingCalls, frag.CryptoEntryPoints = ann.CryptoOperations, ann.SupportingCalls, ann.CryptoEntryPoints
	frag.RulesVersion = p.opts.RulesVersion
	comp := pr.Component{Fragment: frag}
	stored, err := pr.DecodeStoredReport(findings, "")
	if err != nil {
		comp.StoredErr = err.Error()
	} else {
		comp.Stored = &stored
	}
	return comp, nil
}

// graphKey is dep's cache key. A Maven release never changes, so the
// package and version stand for its sources; a SNAPSHOT is keyed by its
// sources JAR's content too.
func (p *preparer) graphKey(dep Dependency) (string, error) {
	digests := make([]string, 0, len(dep.TypeJARs))
	for _, jar := range dep.TypeJARs {
		d, err := p.digest(jar)
		if err != nil {
			return "", err
		}
		digests = append(digests, d)
	}
	sources := dep.SourcesDigest
	if sources == "" && dep.SourcesJAR != nil && strings.HasSuffix(dep.Key.Version, "-SNAPSHOT") {
		jar, err := dep.SourcesJAR(context.Background())
		if err == nil {
			sources, err = p.digest(jar)
		}
		if err != nil {
			return "", err
		}
	}
	return GraphKey(dep.Key.Purl, dep.Key.Version, sources, digests, gf.GraphAlgoVersionForPurl(dep.Key.Purl), gf.SchemaVersion), nil
}

func (p *preparer) digest(path string) (string, error) {
	p.mu.Lock()
	d, ok := p.digests[path]
	p.mu.Unlock()
	if ok {
		return d, nil
	}
	d, err := FileDigest(path)
	if err != nil {
		return "", err
	}
	p.mu.Lock()
	p.digests[path] = d
	p.mu.Unlock()
	return d, nil
}

// bytesPerSourceByte estimates a dependency's mining memory from its
// source size, minMiningBytes is the least any dependency is given. Measured
// on the 162 PoC dependencies mined one per process: peak RSS above the
// process's baseline (the Java platform index, which an offline scan shares)
// is 70 to 135 times the Java source size for the large ones (bcprov 13.5 MB
// of source: 1.7 GB; poi-ooxml-lite 40 MB: 2.8 GB).
const (
	bytesPerSourceByte = 120
	minMiningBytes     = 128 << 20
)

// MemoryEstimate uses the Java measurements as a scheduling heuristic for
// all source-based miners. It does not predict the final stitched graph size.
func MemoryEstimate(dir string) int64 {
	var total int64
	utils.Discard(filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return nil //nolint:nilerr // size estimates are best effort for unreadable paths
		}
		switch strings.ToLower(filepath.Ext(path)) {
		case ".go", ".java", ".py", ".pyi", ".rs", ".rb", ".cs",
			".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts":
			if info, err := d.Info(); err == nil {
				total += info.Size()
			}
		}
		return nil
	}))
	return max(total*bytesPerSourceByte, minMiningBytes)
}
