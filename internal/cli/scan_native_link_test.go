package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/scanoss/reach/javaruntime"

	"github.com/scanoss/crypto-finder/internal/engine"
	"github.com/scanoss/crypto-finder/internal/entities"
	"github.com/scanoss/crypto-finder/internal/oid"
	scanutil "github.com/scanoss/crypto-finder/internal/scan"
)

type nativeFinding struct {
	Reachability     string `json:"reachability"`
	UnresolvedReason string `json:"unresolved_reason"`
	CallChains       [][]struct {
		FunctionName string `json:"function_name"`
		RootKind     string `json:"root_kind"`
	} `json:"call_chains"`
}

// exportNativeFindings exports the call graph of dir as the scan command does,
// with one MD5 finding in file at each line. The graph it exports is also
// written as a fragment, so it must come out as it went in.
func exportNativeFindings(t *testing.T, dir, file string, lines ...int) []nativeFinding {
	t.Helper()
	finding := entities.Finding{FilePath: file, Language: "c"}
	for _, line := range lines {
		finding.CryptographicAssets = append(finding.CryptographicAssets, entities.CryptographicAsset{
			StartLine: line, EndLine: line, Match: "MD5(d, n, out)",
			Rules: []entities.RuleInfo{{ID: "c.md5"}}, Metadata: map[string]string{"algorithmName": "MD5"},
		})
	}
	report := &entities.InterimReport{Findings: []entities.Finding{finding}}
	engine.EnsureFindingSources(report)
	engine.AssignFindingIDs(report)

	graphs := newGraphStore(dir, "")
	result, err := buildStandaloneCallGraphResultForEcosystem(graphs, dir, report, "c", javaruntime.Config{}, false, "", nil, true)
	require.NoError(t, err)
	attachNativeSiblingGraph(graphs, dir, report, result, false, nil)
	before, err := json.Marshal(result.CallGraph)
	require.NoError(t, err)

	resolved, err := oid.NewDefaultResolver().PrepareReport(report)
	require.NoError(t, err)
	out := filepath.Join(t.TempDir(), "callgraph.json")
	require.NoError(t, scanutil.ExportResolvedCallGraph(out, "json", result, resolved.ReportClone(), scanutil.CallGraphExportOptions{ProjectReachability: true}))
	after, err := json.Marshal(result.CallGraph)
	require.NoError(t, err)
	require.JSONEq(t, string(before), string(after))

	data, err := os.ReadFile(out)
	require.NoError(t, err)
	var export struct {
		FindingGraphs []nativeFinding `json:"finding_graphs"`
	}
	require.NoError(t, json.Unmarshal(data, &export))
	return export.FindingGraphs
}

// TestExportLinksNativeCallsAcrossDirectories covers a function that uses
// cryptography and is called only from another directory. The builder keys a
// function by its directory, so its callers were not found and the finding
// was exported as unreachable while main runs it.
func TestExportLinksNativeCallsAcrossDirectories(t *testing.T) {
	const header = "void digest(const char *d, unsigned long n, unsigned char *out);\n"
	const library = "#include \"hash.h\"\nvoid digest(const char *d, unsigned long n, unsigned char *out) { MD5(d, n, out); }\nvoid idle(const char *d, unsigned long n, unsigned char *out) { MD5(d, n, out); }\n"
	const call = "int main(void) { unsigned char out[16]; digest(\"x\", 1, out); return 0; }\n"
	for name, files := range map[string]map[string]string{
		"c":                {"app/main.c": call},
		"c called by c++":  {"app/main.cpp": "extern \"C\" {\n#include \"../lib/hash.h\"\n}\n" + call},
		"through a macro":  {"app/main.c": "#include \"../lib/util.h\"\nint main(void) { unsigned char out[16]; DIGEST(\"x\", out); return 0; }\n", "lib/util.h": "#define DIGEST(d, out) digest(d, 1, out)\n"},
		"in one directory": {"lib/main.c": call},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			files["lib/hash.h"], files["lib/hash.c"] = header, library
			writeNativeFiles(t, dir, files)
			findings := exportNativeFindings(t, dir, "lib/hash.c", 2, 3)
			require.Len(t, findings, 2)
			called, idle := findings[0], findings[1]
			require.Equal(t, "reachable", called.Reachability)
			require.Len(t, called.CallChains, 1)
			require.Len(t, called.CallChains[0], 2)
			require.Equal(t, "main", called.CallChains[0][0].RootKind)
			require.Equal(t, "lib.digest", called.CallChains[0][1].FunctionName)
			require.Equal(t, "unreachable", idle.Reachability, "nothing calls it, and nothing names it")
		})
	}
}

// TestExportLeavesAmbiguousNativeCallsUnknown covers a call whose name two
// directories define, as the TLS backends of a client do. Which one runs
// depends on what the build links, so the graph follows the call to neither,
// and nothing proves that one of them does not run.
func TestExportLeavesAmbiguousNativeCallsUnknown(t *testing.T) {
	dir := t.TempDir()
	const backend = "void digest(const char *d, unsigned long n, unsigned char *out) { MD5(d, n, out); }\n"
	writeNativeFiles(t, dir, map[string]string{
		"openssl/hash.c": backend,
		"mbedtls/hash.c": backend,
		"app/main.c":     "int main(void) { unsigned char out[16]; digest(\"x\", 1, out); return 0; }\n",
	})
	findings := exportNativeFindings(t, dir, "openssl/hash.c", 1)
	require.Len(t, findings, 1)
	require.Equal(t, "unknown", findings[0].Reachability)
	require.Equal(t, "unresolved_dispatch", findings[0].UnresolvedReason)
}

func writeNativeFiles(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for file, src := range files {
		path := filepath.Join(dir, file)
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o750))
		require.NoError(t, os.WriteFile(path, []byte(src), 0o600))
	}
}
