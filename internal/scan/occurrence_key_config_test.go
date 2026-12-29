// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: GPL-2.0-only
//
// This program is free software; you can redistribute it and/or
// modify it under the terms of the GNU General Public License
// as published by the Free Software Foundation; version 2.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program; if not, write to the Free Software
// Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301, USA.

package scan

import (
	"strings"
	"testing"

	"github.com/scanoss/reach/callgraph"

	"github.com/scanoss/crypto-finder/internal/engine"
	"github.com/scanoss/crypto-finder/internal/entities"
)

// A configuration entry keeps the key its detector gave it: three groups on
// one line, or three assets of one binary certificate, must not share one.
func TestOccurrenceKeysKeepConfigEntryKeys(t *testing.T) {
	asset := func(line int, key string) entities.CryptographicAsset {
		return entities.CryptographicAsset{
			StartLine: line, EndLine: line, Match: "Groups = a:b:c", Origin: entities.OriginConfig,
			OccurrenceKey: key, Rules: []entities.RuleInfo{{ID: "config.openssl.groups.group"}}, Metadata: map[string]string{"assetType": "algorithm"},
		}
	}
	report := &entities.InterimReport{Findings: []entities.Finding{
		{FilePath: "openssl.cnf", Language: "config", CryptographicAssets: []entities.CryptographicAsset{asset(7, "cfg1:a"), asset(7, "cfg1:b"), asset(7, "cfg1:c")}},
		{FilePath: "server.der", Language: "config", CryptographicAssets: []entities.CryptographicAsset{asset(0, "cfg1:d"), asset(0, "cfg1:e")}},
	}}
	AssignOccurrenceKeys(&engine.DepScanResult{Report: report, CallGraph: &callgraph.CallGraph{}})
	var got []string
	for _, f := range report.Findings {
		for _, a := range f.CryptographicAssets {
			got = append(got, a.OccurrenceKey)
		}
	}
	if want := "cfg1:a cfg1:b cfg1:c cfg1:d cfg1:e"; strings.Join(got, " ") != want {
		t.Fatalf("keys %v, want %s", got, want)
	}
}

// The call-graph export lists code only: a configuration entry has no graph,
// wherever it sits among the findings.
func TestCallGraphExportLeavesFileAssetsOut(t *testing.T) {
	file := entities.CryptographicAsset{StartLine: 2, Origin: entities.OriginConfig, OccurrenceKey: "cfg1:a"}
	code := entities.CryptographicAsset{StartLine: 5, Origin: entities.OriginCode, OccurrenceKey: "v1:b"}
	got := callGraphExportAssetsFromFindings([]entities.Finding{
		{FilePath: "nginx.conf", Language: "config", CryptographicAssets: []entities.CryptographicAsset{file}},
		{FilePath: "App.java", Language: "java", CryptographicAssets: []entities.CryptographicAsset{file, code, file}},
	})
	if len(got) != 1 || got[0].asset.OccurrenceKey != "v1:b" {
		t.Fatalf("exported %d assets, want the code asset only", len(got))
	}
}

// The graph fragment annotates code only: config assets are dropped, and a
// finding left without assets goes too.
func TestCodeFindingsDropsConfigAssets(t *testing.T) {
	file := entities.CryptographicAsset{Origin: entities.OriginConfig, OccurrenceKey: "cfg1:a"}
	code := entities.CryptographicAsset{Origin: entities.OriginCode, OccurrenceKey: "v1:b"}
	in := []entities.Finding{
		{FilePath: "nginx.conf", CryptographicAssets: []entities.CryptographicAsset{file}},
		{FilePath: "App.java", CryptographicAssets: []entities.CryptographicAsset{file, code}},
	}
	got := codeFindings(in)
	if len(got) != 1 || got[0].FilePath != "App.java" || len(got[0].CryptographicAssets) != 1 || got[0].CryptographicAssets[0].OccurrenceKey != "v1:b" {
		t.Fatalf("got %+v", got)
	}
	if len(in[1].CryptographicAssets) != 2 {
		t.Error("the input findings were changed")
	}
}
