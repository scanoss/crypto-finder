// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: GPL-2.0-only

package cli

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/scanoss/reach/graphfrag"
	"github.com/stretchr/testify/require"
)

// An application reaches the crypto of a library two dependencies away, and
// each step of the route shows what the source checks before the next call:
// the application's from its own graph, the libraries' from the mined ones.
func TestScanOfflineRouteConditions(t *testing.T) {
	if testing.Short() {
		t.Skip("requires a compiled CLI")
	}
	root := t.TempDir()
	for name, text := range map[string]string{
		"app/go.mod": "module example.com/app\n\ngo 1.22\n\nrequire (\n\texample.com/liba v1.0.0\n\texample.com/libb v1.0.0 // indirect\n)\n\n" +
			"replace example.com/liba => ../liba\n\nreplace example.com/libb => ../libb\n",
		"app/main.go": "package main\n\nimport (\n\t\"os\"\n\n\t\"example.com/liba\"\n)\n\nfunc main() {\n\tsign := os.Getenv(\"SIGN\") != \"\"\n" +
			"\tif sign {\n\t\tliba.Seal([]byte(\"k\"))\n\t}\n}\n",
		"liba/go.mod": "module example.com/liba\n\ngo 1.22\n\nrequire example.com/libb v1.0.0\n\nreplace example.com/libb => ../libb\n",
		"liba/a.go":   "package liba\n\nimport \"example.com/libb\"\n\nfunc Seal(key []byte) {\n\tlibb.EncodeAll(libb.New(key))\n}\n",
		"libb/go.mod": "module example.com/libb\n\ngo 1.22\n",
		"libb/b.go": "package libb\n\nimport (\n\t\"crypto/hmac\"\n\t\"crypto/sha256\"\n)\n\ntype Codec interface{ Encode() }\n\n" +
			"type Cookie struct{ key []byte }\n\nfunc New(key []byte) *Cookie { return &Cookie{key: key} }\n\n" +
			"func (c *Cookie) Encode() {\n\tif c.key == nil {\n\t\treturn\n\t}\n\thmac.New(sha256.New, c.key)\n}\n\n" +
			"func EncodeAll(codecs ...Codec) {\n\tfor _, codec := range codecs {\n\t\tcodec.Encode()\n\t}\n}\n",
		"rules/cards/go/example/rules.cards": "# Synthetic: made-up rules, not a ruleset release.\nformat: scanoss-cards/3\nrules:\n  example.go.hmac:\n" +
			"    severity: \"INFO\"\n    message: \"Example HMAC\"\n    crypto:\n      assetType: \"algorithm\"\n      algorithmFamily: \"HMAC\"\n" +
			"cards:\n- rule: example.go.hmac\n  match: {call: crypto/hmac.New}\n",
	} {
		writeAnnotateCardsFile(t, filepath.Join(root, name), text)
	}
	export := filepath.Join(root, "callgraph.json")
	cmd := exec.CommandContext(t.Context(), buildProgressCryptoFinder(t), "scan", "--no-remote-rules", "--rules-dir", filepath.Join(root, "rules"),
		"--scan-dependencies", "--offline", "--export-callgraph", export, "--output", filepath.Join(root, "findings.json"), ".")
	cmd.Dir = filepath.Join(root, "app")
	cmd.Env = append(os.Environ(), "HOME="+filepath.Join(root, "home"), "GOPROXY=off", "GOFLAGS=-mod=mod", "GOTOOLCHAIN=local")
	output, err := cmd.CombinedOutput()
	require.NoError(t, err, string(output))

	data, err := os.ReadFile(export)
	require.NoError(t, err)
	var document graphfrag.CallgraphExport
	require.NoError(t, json.Unmarshal(data, &document))
	require.Equal(t, graphfrag.CallgraphInternedSchemaVersion, document.SchemaVersion)
	require.Len(t, document.FindingGraphs, 1)
	finding := &document.FindingGraphs[0]
	require.Equal(t, graphfrag.ReachabilityReachable, finding.Reachability)
	require.Len(t, finding.CallChains, 1)
	conditions := make([][]graphfrag.ExportCondition, 0, 4)
	for i := range finding.CallChains[0] {
		conditions = append(conditions, finding.CallChains[0][i].Conditions)
	}
	require.Equal(t, [][]graphfrag.ExportCondition{
		{{Kind: "if", Expression: "sign", Line: 11}},
		{},
		{},
		{{Kind: "after_exit", Expression: "c.key == nil", Negated: true, Line: 15}},
	}, conditions, "main, Seal, EncodeAll, Encode")
}
