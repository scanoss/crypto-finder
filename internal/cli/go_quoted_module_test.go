// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: GPL-2.0-only

package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/scanoss/reach/graphfrag"
	"github.com/scanoss/reach/javaruntime"
	"github.com/scanoss/reach/skip"

	"github.com/scanoss/crypto-finder/internal/entities"
	scanutil "github.com/scanoss/crypto-finder/internal/scan"
)

// A Go module scanned at its own root whose go.mod quotes its path, as
// gopkg.in/yaml.v3 does (`module "gopkg.in/yaml.v3"`), keys its fragment by
// the unquoted path that importers and vulnerability cards write.
func TestGoQuotedModulePathFragmentKeysWithoutQuotes(t *testing.T) {
	target := t.TempDir()
	files := map[string]string{
		"go.mod": "module \"example.com/quoted.v2\" // quoted, as gopkg.in modules do\n\ngo 1.21\n",
		"quoted.go": `package quoted

import "strings"

type T struct{}

func (t *T) M(s string) string { return strings.ToUpper(s) }

func F(s string) string {
	return (&T{}).M(s)
}
`,
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(target, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	report := &entities.InterimReport{}
	result, err := buildStandaloneCallGraphResult(newGraphStore(target, ""), target, report, []string{"go"},
		javaruntime.Config{}, false, "", skip.NewMatcher(nil, true))
	if err != nil {
		t.Fatalf("build Go call graph: %v", err)
	}
	resolved, err := prepareScanOIDProjection(report, true)
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "fragment.json")
	if err := scanutil.ExportResolvedGraphFragment(out, "json", result, resolved); err != nil {
		t.Fatalf("export fragment: %v", err)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), `\"example.com/quoted.v2\"`) {
		t.Fatalf("the fragment spells the module path with its quotes")
	}
	var export graphfrag.GraphFragmentExport
	if err := json.Unmarshal(data, &export); err != nil {
		t.Fatal(err)
	}
	export.RestoreElided()
	if export.ScanMetadata.RootModule != "example.com/quoted.v2" {
		t.Errorf("root_module = %q, want example.com/quoted.v2", export.ScanMetadata.RootModule)
	}
	keys := map[string]string{}
	for _, fn := range export.Functions {
		keys[fn.Key] = fn.CanonicalSignature
	}
	for _, want := range []string{"example.com/quoted.v2.F", "example.com/quoted.v2.(*T).M"} {
		signature, ok := keys[want]
		if !ok {
			t.Fatalf("no function %q in the fragment; functions %v", want, keys)
		}
		if !strings.HasPrefix(signature, "example.com/quoted.v2.") {
			t.Errorf("%s canonical signature = %q", want, signature)
		}
	}
}
