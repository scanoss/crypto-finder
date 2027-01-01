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

package converter

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/scanoss/crypto-finder/internal/entities"
	"github.com/scanoss/crypto-finder/internal/pqc"
)

// TestPairsOfPublishedShapes groups every two metadata shapes of the PQC
// dataset that share a component, in both orders. A component without the
// marker says nothing about PQC that is false for one of them, and one with it
// names only a parameter of the finding it shows.
func TestPairsOfPublishedShapes(t *testing.T) {
	t.Parallel()
	groups := map[string][]*entities.CryptographicAsset{}
	for _, metadata := range publishedShapes(t) {
		if metadata["assetType"] == "" {
			metadata["assetType"] = AssetTypeAlgorithm
		}
		asset := &entities.CryptographicAsset{Metadata: metadata}
		key := metadata["assetType"] + NewAggregator().getAggregationKey(asset, "f")
		groups[key] = append(groups[key], asset)
	}
	var refresher pqc.Refresher
	marked, unmarked := 0, 0
	for _, group := range groups {
		for i, first := range group {
			for j, second := range group {
				if i == j {
					continue
				}
				switch checkPair(t, &refresher, first, second) {
				case "marked":
					marked++
				case "unmarked":
					unmarked++
				}
			}
		}
	}
	if marked == 0 || unmarked == 0 {
		t.Fatalf("%d pairs marked and %d not: nothing was compared", marked, unmarked)
	}
	t.Logf("%d pairs marked, %d not", marked, unmarked)
}

// checkPair converts two findings of one component and says whether it is
// marked, or nothing when it is not written.
func checkPair(t *testing.T, refresher *pqc.Refresher, first, second *entities.CryptographicAsset) string {
	t.Helper()
	aggregated, err := NewAggregator().AggregateAssets(&entities.InterimReport{Findings: []entities.Finding{
		{FilePath: "f", CryptographicAssets: []entities.CryptographicAsset{*first, *second}},
	}})
	if err != nil || len(aggregated) != 1 {
		t.Fatalf("%v with %v: %d groups, %v", first.Metadata, second.Metadata, len(aggregated), err)
	}
	component, err := NewConverter().convertAggregatedAsset(&aggregated[0])
	if err != nil { // no algorithmPrimitive
		return ""
	}
	properties := propertyValues(component)
	// says reports whether all the component says about PQC holds for asset.
	says := func(asset *entities.CryptographicAsset) bool {
		own := map[string]string{}
		for _, p := range pqc.Properties(refresher.Current(asset)) {
			own[p.Name] = p.Value
		}
		for name, value := range properties {
			if strings.HasPrefix(name, "scanoss:pqc") && name != "scanoss:pqcDateScope" && name != "scanoss:pqcDateParameter" && own[name] != value {
				return false
			}
		}
		return own["scanoss:pqcNISTMissing"] == properties["scanoss:pqcNISTMissing"]
	}
	if properties["scanoss:pqcDateScope"] == "" {
		if !says(first) || !says(second) || properties["scanoss:pqcDateParameter"] != "" {
			t.Errorf("not marked: %v with %v gives %v", first.Metadata, second.Metadata, properties)
		}
		return "unmarked"
	}
	parameter := properties["scanoss:pqcDateParameter"]
	states := func(asset *entities.CryptographicAsset) bool {
		if parameter == "" {
			return says(asset)
		}
		digest := strings.Contains(strings.ReplaceAll(asset.Metadata["algorithmName"], "-", ""), "SHA"+parameter)
		for _, field := range []string{"ellipticCurve", "materialCurve", "curve", "keyLength", "materialSize", "algorithmParameterSetIdentifier"} {
			if asset.Metadata[field] == parameter && (!digest || field != "algorithmParameterSetIdentifier") {
				return says(asset)
			}
		}
		return false
	}
	if says(first) && says(second) || !states(first) && !states(second) {
		t.Errorf("wrongly marked: %v with %v gives %v", first.Metadata, second.Metadata, properties)
	}
	if a := component.CryptoProperties.AlgorithmProperties; properties["scanoss:curve"] != "" || a != nil && a.ParameterSetIdentifier != "" {
		t.Errorf("one parameter for both: %v with %v gives %v", first.Metadata, second.Metadata, properties)
	}
	return "marked"
}

// publishedShapes are the metadata shapes the PQC dataset is tested with.
func publishedShapes(t *testing.T) []map[string]string {
	t.Helper()
	dir, err := exec.CommandContext(t.Context(), "go", "list", "-m", "-f", "{{.Dir}}", "github.com/scanoss/crypto-pqc-dataset").Output()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(strings.TrimSpace(string(dir)), "testdata", "nist-shapes.json"))
	if err != nil {
		t.Fatal(err)
	}
	var published struct {
		Groups []struct {
			Metadata []map[string]string `json:"metadata"`
		} `json:"groups"`
	}
	if err := json.Unmarshal(data, &published); err != nil {
		t.Fatal(err)
	}
	var shapes []map[string]string
	for _, group := range published.Groups {
		shapes = slices.Concat(shapes, group.Metadata)
	}
	return shapes
}
