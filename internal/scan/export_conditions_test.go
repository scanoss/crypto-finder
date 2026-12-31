// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: GPL-2.0-only

package scan

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/scanoss/reach/callgraph"
	"github.com/scanoss/reach/graphfrag"

	"github.com/scanoss/crypto-finder/internal/dependency"
	"github.com/scanoss/crypto-finder/internal/engine"
	"github.com/scanoss/crypto-finder/internal/entities"
)

const conditionsAppSource = `package main

import (
	"crypto/md5"
	"os"

	"example.com/lib"
)

type options struct{ legacy bool }

func main() {
	run(options{legacy: len(os.Args) > 1}, "x")
}

func run(o options, name string) {
	if o.legacy {
		digest(name)
	}
}

func digest(name string) {
	switch name {
	case "a", "b":
		return
	default:
		md5.New()
	}
	lib.Sum(name)
}
`

const conditionsLibSource = `package lib

import "crypto/sha1"

func Sum(name string) {
	if name != "" {
		sha1.New()
	}
}
`

// conditionsExport exports a Go application with one finding of its own and
// one in a dependency scanned with it.
func conditionsExport(t *testing.T, served string) map[string]any {
	t.Helper()
	return conditionsExportOf(t, conditionsAppSource, served)
}

func conditionsExportOf(t *testing.T, appSource, served string) map[string]any {
	t.Helper()
	app, lib := t.TempDir(), t.TempDir()
	writeSource(t, filepath.Join(app, "main.go"), appSource)
	writeSource(t, filepath.Join(lib, "lib.go"), conditionsLibSource)
	graph, err := callgraph.NewBuilderForEcosystem(ecosystemGo, callgraph.NewGoParser()).BuildFromDirectories(
		[]callgraph.PackageDir{
			{Dir: app, ImportPath: "example.com/app"},
			{Dir: lib, ImportPath: "example.com/lib", Version: "v1.0.0"},
		}, nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	asset := func(id, source, match string) entities.CryptographicAsset {
		before, _, found := strings.Cut(source, match)
		if !found {
			t.Fatalf("no %q in the source", match)
		}
		line := strings.Count(before, "\n") + 1
		col := len(before) - strings.LastIndex(before, "\n")
		return entities.CryptographicAsset{
			FindingID: id, StartLine: line, EndLine: line, StartCol: col, EndCol: col + len(match),
			Match: match, Metadata: map[string]string{"assetType": "algorithm"},
		}
	}
	info := &entities.DependencyInfo{Module: "example.com/lib", Version: "v1.0.0", PURL: "pkg:golang/example.com/lib@v1.0.0"}
	own := asset("own", appSource, "md5.New()")
	dep := asset("dep", conditionsLibSource, "sha1.New()")
	dep.Source, dep.DependencyInfo = "dependency", info
	if served != "" {
		dep.Served = &entities.ServedReachability{Reachability: graphfrag.ReachabilityReachable, CallChains: json.RawMessage(served)}
	}
	path := filepath.Join(t.TempDir(), "callgraph.json")
	if err := exportCallGraphWithOptions(path, "json", &engine.DepScanResult{
		Report: &entities.InterimReport{Findings: []entities.Finding{
			{FilePath: "main.go", Language: "go", CryptographicAssets: []entities.CryptographicAsset{own}},
			{FilePath: "lib.go", Language: "go", CryptographicAssets: []entities.CryptographicAsset{dep}},
		}},
		CallGraph: graph, Ecosystem: ecosystemGo, ProjectRoot: app, RootModule: "example.com/app",
		Dependencies: []dependency.Dependency{{Module: info.Module, Version: info.Version, Dir: lib}},
	}, CallGraphExportOptions{InternedFrames: true}); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]any
	if err := json.Unmarshal(data, &document); err != nil {
		t.Fatal(err)
	}
	return document
}

// frameConditions returns the conditions of each frame of a finding's only
// chain; a frame that carries none stays nil.
func frameConditions(t *testing.T, document map[string]any, id string) [][]graphfrag.ExportCondition {
	t.Helper()
	raw, err := json.Marshal(document["finding_graphs"])
	if err != nil {
		t.Fatal(err)
	}
	var findings []struct {
		FindingID  string `json:"finding_id"`
		CallChains [][]struct {
			Conditions []graphfrag.ExportCondition `json:"conditions"`
		} `json:"call_chains"`
	}
	if err := json.Unmarshal(raw, &findings); err != nil {
		t.Fatal(err)
	}
	for _, finding := range findings {
		if finding.FindingID != id {
			continue
		}
		if len(finding.CallChains) != 1 {
			t.Fatalf("%s has %d chains, want 1", id, len(finding.CallChains))
		}
		out := make([][]graphfrag.ExportCondition, 0, len(finding.CallChains[0]))
		for _, frame := range finding.CallChains[0] {
			out = append(out, frame.Conditions)
		}
		return out
	}
	t.Fatalf("no finding graph for %s", id)
	return nil
}

// Each application frame carries the conditions its call to the next frame
// runs under and the last one those of the crypto call; a function with none
// says so with an empty list.
func TestExportCallGraph_ConditionsOnApplicationFrames(t *testing.T) {
	t.Parallel()
	document := conditionsExport(t, "")
	got := frameConditions(t, document, "own")
	want := [][]graphfrag.ExportCondition{
		{},
		{{Kind: "if", Expression: "o.legacy", Line: 17}},
		{{Kind: "default", Subject: "name", Line: 26}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("own finding conditions = %+v, want %+v", got, want)
	}
	if result := validateCallgraphDocument(t, "callgraph-schema-6.19.json", document); !result.Valid() {
		t.Errorf("export does not match callgraph-schema-6.19.json: %v", result.Errors())
	}
}

// An application with no condition anywhere says so on every frame.
func TestExportCallGraph_UnconditionalApplication(t *testing.T) {
	t.Parallel()
	source := "package main\n\nimport \"crypto/md5\"\n\nfunc main() { digest() }\n\nfunc digest() { md5.New() }\n"
	want := [][]graphfrag.ExportCondition{{}, {}}
	if got := frameConditions(t, conditionsExportOf(t, source, ""), "own"); !reflect.DeepEqual(got, want) {
		t.Errorf("conditions = %#v, want two empty lists", got)
	}
}

// A live graph records no conditions for a dependency, so its frame carries
// none: an empty list would claim the call is unconditional.
func TestExportCallGraph_NoConditionsClaimedForDependencyFrame(t *testing.T) {
	t.Parallel()
	got := frameConditions(t, conditionsExport(t, ""), "dep")
	if len(got) != 4 {
		t.Fatalf("dependency finding has %d frames, want main, run, digest, Sum", len(got))
	}
	if got[2] == nil {
		t.Error("application frame digest carries no conditions field")
	}
	if got[3] != nil {
		t.Errorf("dependency frame conditions = %+v, want the field absent", got[3])
	}
}

// Chains a server decided keep the conditions the server put on them, and its
// absent and empty lists on dependency frames stay distinct. The server is not
// sent the application's conditions, so the export adds them from its graph.
func TestExportCallGraph_ServedConditionsPassThrough(t *testing.T) {
	t.Parallel()
	document := conditionsExport(t, `[[
		{"function_key":"example.com/app.run","function_name":"run"},
		{"function_key":"example.com/app.digest","function_name":"digest","entry_call":{"function_name":"digest","line":18,"call_site_column":3}},
		{"function_key":"example.com/lib.Sum#1","function_name":"Sum","conditions":[],"entry_call":{"function_name":"Sum","line":30}},
		{"function_key":"example.com/lib.old#1","function_name":"old"},
		{"function_key":"example.com/lib.sum#1","function_name":"sum","conditions":[{"kind":"after_exit","expression":"name == \"\"","negated":true,"line":6}]}
	]]`)
	got := frameConditions(t, document, "dep")
	want := [][]graphfrag.ExportCondition{{{Kind: "if", Expression: "o.legacy", Line: 17}}, {}, {}, nil, {{Kind: "after_exit", Expression: `name == ""`, Negated: true, Line: 6}}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("served conditions = %+v, want %+v", got, want)
	}
}

// A served frame may not say where it was called from. The application frame
// before it then has no known call to place, so it must claim nothing: an empty
// list would say that the call is unconditional.
func TestExportCallGraph_ServedFrameWithoutCallSite(t *testing.T) {
	t.Parallel()
	document := conditionsExport(t, `[[
		{"function_key":"example.com/app.digest","function_name":"digest"},
		{"function_key":"example.com/lib.old#1","function_name":"old"}
	]]`)
	got := frameConditions(t, document, "dep")
	if len(got) != 2 || got[0] != nil {
		t.Errorf("served conditions = %+v, want none on the application frame", got)
	}
}

// The 6.19 schema rejects a malformed value of each field a condition has.
func TestCallgraphSchema619_RejectsMalformedConditions(t *testing.T) {
	t.Parallel()
	for _, condition := range []map[string]any{
		{"kind": "while", "line": 1},
		{"kind": "if", "line": 0},
		{"kind": "if"},
		{"kind": "if", "line": 1, "expression": 3},
		{"kind": "case", "line": 1, "subject": false},
		{"kind": "else", "line": 1, "negated": "yes"},
		{"kind": "if", "line": 1, "file": "main.go"},
	} {
		document := conditionsExport(t, "")
		if !setFirst(document, nil, nil, "conditions", []any{condition}) {
			t.Fatal("export has no conditions to corrupt")
		}
		if validateCallgraphDocument(t, "callgraph-schema-6.19.json", document).Valid() {
			t.Errorf("callgraph-schema-6.19.json accepted %v", condition)
		}
	}
}
