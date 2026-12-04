// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: GPL-2.0-only

// Package cryptoreachgolden_test pins what github.com/scanoss/reach/cryptoreach
// serves over real mined data. Its fixture carries the private ruleset's rule
// ids and messages, so it lives here and not in reach, which is public.
package cryptoreachgolden_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"flag"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	appreach "github.com/scanoss/reach/cryptoreach"
	"github.com/scanoss/reach/cryptoreach/conditioned"
	gf "github.com/scanoss/reach/graphfrag"
)

var updateGolden = flag.Bool("update-golden", false, "rewrite testdata/golden")

// The fixture is real miner data, the same the API's endpoint tests
// read: commons-codec 1.17.0 as the cards miner stored it (structural graph,
// crypto annotation, findings report) and the call sites
// client-encryption-java 1.8.7 makes into it.
var codecKey = appreach.ComponentKey{Purl: "pkg:maven/commons-codec/commons-codec", Version: "1.17.0"}

// codecReachable are the commons-codec findings the project reaches, by their
// stored finding ids (verified against the labeled benchmark case and its
// neighbors).
var codecReachable = []string{
	"12c58084", "40019d42", "41049e89", "42337331", "5b42943f", "65df9163",
	"7e16fea9", "7f5f8c1a", "84f415ad", "9692402e", "cbdb495d", "fe6e4412",
}

var goldenMissing = appreach.ComponentKey{Purl: "pkg:maven/com.example/not-mined", Version: "1.0"}

func readGzipFixture(t *testing.T, name string) []byte {
	t.Helper()
	f, err := os.Open(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	zr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// codecComponent loads commons-codec as a caller does: the structural graph,
// the annotation's crypto sections and, when withReport, the findings report.
func codecComponent(t *testing.T, withReport bool) appreach.Component {
	t.Helper()
	frag, err := appreach.DecodeProducerGraph(codecKey, readGzipFixture(t, "commons-codec-1.17.0.graph.json.gz"))
	if err != nil {
		t.Fatal(err)
	}
	var ann struct {
		CryptoOperations  []gf.CryptoOperation  `json:"crypto_operations"`
		SupportingCalls   []gf.SupportingCall   `json:"supporting_calls"`
		CryptoEntryPoints []gf.CryptoEntryPoint `json:"crypto_entry_points"`
	}
	if err := json.Unmarshal(readGzipFixture(t, "commons-codec-1.17.0.annotation.json.gz"), &ann); err != nil {
		t.Fatal(err)
	}
	frag.CryptoOperations, frag.SupportingCalls, frag.CryptoEntryPoints, frag.RulesVersion = ann.CryptoOperations, ann.SupportingCalls, ann.CryptoEntryPoints, "rules-b"
	comp := appreach.Component{Fragment: frag}
	if withReport {
		stored, err := appreach.DecodeStoredReport(readGzipFixture(t, "commons-codec-1.17.0.findings.json.gz"), "")
		if err != nil {
			t.Fatal(err)
		}
		comp.Stored = &stored
	}
	return comp
}

func codecCallSites(t *testing.T) *gf.GraphFragmentExport {
	t.Helper()
	var doc gf.GraphFragmentExport
	if err := json.Unmarshal(readGzipFixture(t, "client-encryption-java.call-sites.json.gz"), &doc); err != nil {
		t.Fatal(err)
	}
	return &doc
}

func verdictsWith(d *appreach.DependencyDTO, want string) []string {
	var out []string
	for _, f := range d.Findings {
		for _, a := range f.CryptographicAssets {
			if a.Reachability+":"+a.ReachabilityReason == want {
				out = append(out, a.FindingID)
			}
		}
	}
	sort.Strings(out)
	return out
}

func TestRunOnMinedData(t *testing.T) {
	plan, rejected := appreach.NewPlan(appreach.Request{
		SchemaVersion: appreach.RequestSchemaVersion,
		Dependencies: []appreach.Dependency{
			{Purl: codecKey.Purl, Version: codecKey.Version, Direct: true},
			{Purl: goldenMissing.Purl, Version: goldenMissing.Version},
		},
		CallSites: codecCallSites(t),
	}, appreach.DefaultLimits)
	if rejected != nil {
		t.Fatalf("rejected: %s", rejected.InfoMessage)
	}
	loaded := map[appreach.ComponentKey]appreach.Component{
		codecKey:      codecComponent(t, true),
		goldenMissing: {Code: appreach.InfoNoInfo, Message: "not mined"},
	}
	stitched := false
	resp, stats, err := plan.Run(context.Background(), loaded, nil, appreach.RunOptions{AfterStitch: func() { stitched = true }})
	if err != nil {
		t.Fatal(err)
	}
	if !stitched || stats.WithGraph != 1 {
		t.Errorf("AfterStitch ran %v, %d components with a graph, want true and 1", stitched, stats.WithGraph)
	}
	if resp.InfoCode != appreach.InfoReady || resp.RulesVersion != "rules-b" || resp.InfoMessage != "1 of 2 dependencies have reachability data" {
		t.Fatalf("envelope %s %q rules %q", resp.InfoCode, resp.InfoMessage, resp.RulesVersion)
	}
	if want := (appreach.Summary{Reachable: 12, Unreachable: 60}); resp.Summary != want {
		t.Errorf("summary %+v, want %+v", resp.Summary, want)
	}
	codec, gone := resp.Dependencies[0], resp.Dependencies[1]
	if got := verdictsWith(codec, "reachable:"); !reflect.DeepEqual(got, codecReachable) {
		t.Errorf("reachable findings %v, want %v", got, codecReachable)
	}
	if codec.FindingCount != 72 || !codec.Direct {
		t.Errorf("commons-codec block findings=%d direct=%v", codec.FindingCount, codec.Direct)
	}
	for _, f := range codec.Findings {
		if !strings.HasPrefix(f.FilePath, "commons-codec:commons-codec@1.17.0/") {
			t.Errorf("finding file %q: want the dependency's prefixed path", f.FilePath)
		}
	}
	if gone.InfoCode != appreach.InfoNoInfo || gone.InfoMessage != "not mined" || len(gone.Findings) != 0 {
		t.Errorf("unmined block %+v", gone)
	}
}

// goldenCase is one project request over the commons-codec fixture whose
// whole response is pinned byte for byte, so a change in reach cannot change
// what the API and the offline client serve unnoticed.
type goldenCase struct {
	name     string
	req      func(t *testing.T) appreach.Request
	loaded   func(t *testing.T) map[appreach.ComponentKey]appreach.Component
	recorded map[appreach.ComponentKey][]string
}

func goldenRequest(chains bool, maxChains int, deps ...appreach.Dependency) func(t *testing.T) appreach.Request {
	return func(t *testing.T) appreach.Request {
		return appreach.Request{SchemaVersion: appreach.RequestSchemaVersion, Dependencies: deps, CallSites: codecCallSites(t), IncludeCallChains: chains, MaxChainsPerFinding: maxChains}
	}
}

func goldenLoaded(withReport bool) func(t *testing.T) map[appreach.ComponentKey]appreach.Component {
	return func(t *testing.T) map[appreach.ComponentKey]appreach.Component {
		return map[appreach.ComponentKey]appreach.Component{
			codecKey:      codecComponent(t, withReport),
			goldenMissing: {Code: appreach.InfoNoInfo, Message: "not mined"},
		}
	}
}

func goldenCases() []goldenCase {
	codecDirect := appreach.Dependency{Purl: codecKey.Purl, Version: codecKey.Version, Direct: true}
	codecIndirect := appreach.Dependency{Purl: codecKey.Purl, Version: codecKey.Version}
	missingDirect := appreach.Dependency{Purl: goldenMissing.Purl, Version: goldenMissing.Version, Direct: true}
	missing := appreach.Dependency{Purl: goldenMissing.Purl, Version: goldenMissing.Version}
	return []goldenCase{
		{name: "verdicts", req: goldenRequest(false, 0, codecDirect, missing), loaded: goldenLoaded(true)},
		{name: "chains-all", req: goldenRequest(true, 0, codecDirect, missing), loaded: goldenLoaded(true)},
		{name: "chains-two", req: goldenRequest(true, 2, codecDirect, missing), loaded: goldenLoaded(true)},
		{name: "annotation-only", req: goldenRequest(true, 1, codecDirect, missing), loaded: goldenLoaded(false)},
		{
			// commons-codec hangs only from a dependency without a graph.
			name:     "via-missing-graph",
			req:      goldenRequest(false, 0, missingDirect, codecIndirect),
			loaded:   goldenLoaded(true),
			recorded: map[appreach.ComponentKey][]string{goldenMissing: {codecKey.Purl}},
		},
		{
			name: "conditioned",
			req: func(t *testing.T) appreach.Request {
				req := goldenRequest(true, 1, codecDirect)(t)
				req.ConditionedRules = []conditioned.Rule{{
					ID: "invented-mac", Symbols: []string{"javax.crypto.Mac.getInstance"},
					Metadata: map[string]string{"assetType": "algorithm", "algorithmName": "$alg", "parameterCondition": `param[0]~=^(?P<alg>Hmac.*)$`},
				}}
				return req
			},
			loaded: goldenLoaded(true),
		},
	}
}

func TestRunGolden(t *testing.T) {
	for _, c := range goldenCases() {
		t.Run(c.name, func(t *testing.T) {
			plan, rejected := appreach.NewPlan(c.req(t), appreach.DefaultLimits)
			if rejected != nil {
				t.Fatalf("rejected: %s", rejected.InfoMessage)
			}
			edges, fromRequest := plan.RequestEdges()
			if !fromRequest {
				edges = plan.EdgesFrom(c.recorded)
			}
			resp, stats, err := plan.Run(context.Background(), c.loaded(t), edges, appreach.RunOptions{})
			if err != nil {
				t.Fatal(err)
			}
			got, err := json.MarshalIndent(struct {
				Response         appreach.Response `json:"response"`
				WithGraph        int               `json:"with_graph"`
				ConditionedAdded int               `json:"conditioned_added"`
			}{resp, stats.WithGraph, stats.ConditionedAdded}, "", " ")
			if err != nil {
				t.Fatal(err)
			}
			checkGolden(t, c.name, got)
		})
	}
}

func checkGolden(t *testing.T, name string, got []byte) {
	t.Helper()
	path := filepath.Join("testdata", "golden", name+".json.gz")
	if *updateGolden {
		var buf bytes.Buffer
		zw, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression)
		if _, err := zw.Write(got); err != nil {
			t.Fatal(err)
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want := readGzipFixture(t, filepath.Join("golden", name+".json.gz"))
	if !bytes.Equal(got, want) {
		t.Fatalf("%s: response differs from testdata/golden/%s.json.gz (run with -update-golden only for an intended change)", name, name)
	}
}
