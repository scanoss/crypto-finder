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
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/scanoss/crypto-finder/internal/entities"
	"github.com/scanoss/crypto-finder/internal/pqc"
)

// TestPairsOfPublishedShapes groups every two metadata shapes of the PQC
// dataset that share a component, in both orders, and compares all the
// component says about PQC with what this file derives on its own from the two
// findings. Invented shapes add the groups without a vulnerable finding whose
// families differ, which the dataset has none of.
func TestPairsOfPublishedShapes(t *testing.T) {
	t.Parallel()
	shapes := publishedShapes(t)
	for _, family := range []string{"DES", "AES", "MD5", "X25519MLKEM768", ""} {
		shapes = append(shapes, map[string]string{"algorithmName": "invented", "algorithmPrimitive": "other", "algorithmFamily": family})
	}
	groups := map[string][]*entities.CryptographicAsset{}
	for _, metadata := range shapes {
		if metadata["assetType"] == "" {
			metadata["assetType"] = AssetTypeAlgorithm
		}
		asset := &entities.CryptographicAsset{Metadata: metadata}
		key := metadata["assetType"] + NewAggregator().getAggregationKey(asset, "f")
		groups[key] = append(groups[key], asset)
	}
	var refresher pqc.Refresher
	pairs := map[string]int{}
	for _, group := range groups {
		for i, first := range group {
			for _, second := range group[i+1:] {
				a, b := checkPair(t, &refresher, first, second), checkPair(t, &refresher, second, first)
				vulnerable := a["scanoss:pqcStatus"] == "vulnerable"
				if vulnerable && b != nil && !maps.Equal(a, b) {
					t.Errorf("the order decides: %v with %v gives %v or %v", first.Metadata, second.Metadata, a, b)
				}
				for _, properties := range []map[string]string{a, b} {
					switch {
					case properties == nil:
						pairs["skipped"]++
					case properties["scanoss:pqcDateScope"] != "":
						pairs["marked"]++
					default:
						pairs["not marked"]++
					}
				}
			}
		}
	}
	if pairs["marked"] == 0 || pairs["not marked"] == 0 {
		t.Fatalf("nothing was compared: %v", pairs)
	}
	t.Log(pairs)
}

// checkPair converts two findings of one component and returns its PQC
// properties, or nil when it is not written.
func checkPair(t *testing.T, refresher *pqc.Refresher, first, second *entities.CryptographicAsset) map[string]string {
	t.Helper()
	aggregated, err := NewAggregator().AggregateAssets(&entities.InterimReport{Findings: []entities.Finding{
		{FilePath: "f", CryptographicAssets: []entities.CryptographicAsset{*first, *second}},
	}})
	if err != nil || len(aggregated) != 1 {
		t.Fatalf("%v with %v: %d groups, %v", first.Metadata, second.Metadata, len(aggregated), err)
	}
	component, err := NewConverter().convertAggregatedAsset(&aggregated[0])
	needs := map[string]string{AssetTypeAlgorithm: "algorithmPrimitive", AssetTypeRelatedCryptoMaterial: "materialType"}[first.Metadata["assetType"]]
	if skipped := needs != "" && first.Metadata[needs] == ""; skipped != (err != nil) || skipped && !strings.Contains(err.Error(), needs) {
		t.Fatalf("%v with %v: %v", first.Metadata, second.Metadata, err)
	}
	if err != nil {
		return nil
	}
	got := propertyValues(component)
	maps.DeleteFunc(got, func(name, _ string) bool { return !strings.HasPrefix(name, "scanoss:pqc") })

	var want []map[string]string
	for _, winner := range soonestOf(refresher, first, second) {
		want = append(want, wantPQC(refresher, winner, first, second))
	}
	if !slices.ContainsFunc(want, func(w map[string]string) bool { return maps.Equal(got, w) }) {
		t.Errorf("%v with %v gives %v, want one of %v", first.Metadata, second.Metadata, got, want)
	}
	if got["scanoss:pqcDateScope"] != "" {
		if a := component.CryptoProperties.AlgorithmProperties; propertyValues(component)["scanoss:curve"] != "" || a != nil && a.ParameterSetIdentifier != "" {
			t.Errorf("one parameter for both: %v with %v", first.Metadata, second.Metadata)
		}
	}
	return got
}

// soonestOf returns the finding whose classification the component must show:
// the one with the earlier NIST dates, or else with more missing facts, or the
// first when none is vulnerable. It returns both when these do not decide.
func soonestOf(refresher *pqc.Refresher, first, second *entities.CryptographicAsset) []*entities.CryptographicAsset {
	rank := func(asset *entities.CryptographicAsset) []int {
		c := refresher.Current(asset)
		switch {
		case c == nil || c.Status != "vulnerable":
			return []int{9999}
		case c.NIST.Status == "disallowed":
			return []int{0, 0, -len(c.NIST.Missing)}
		}
		for _, d := range c.Deadlines {
			if d.Source == "NIST Transition Timelines" && d.DeprecatedAfter == 0 {
				return []int{d.DisallowedAfter, d.DisallowedAfter, -len(c.NIST.Missing)}
			} else if d.Source == "NIST Transition Timelines" {
				return []int{d.DeprecatedAfter, d.DisallowedAfter, -len(c.NIST.Missing)}
			}
		}
		return []int{9998} // vulnerable, without a date
	}
	a, b := rank(first), rank(second)
	switch order := slices.Compare(a, b); {
	case order < 0 || a[0] == 9999 && b[0] == 9999:
		return []*entities.CryptographicAsset{first}
	case order > 0:
		return []*entities.CryptographicAsset{second}
	}
	return []*entities.CryptographicAsset{first, second}
}

// wantPQC is all a component that shows winner must say about PQC.
func wantPQC(refresher *pqc.Refresher, winner, first, second *entities.CryptographicAsset) map[string]string {
	want, a, b := ownPQC(refresher.Current(winner)), ownPQC(refresher.Current(first)), ownPQC(refresher.Current(second))
	if want["scanoss:pqcStatus"] != "vulnerable" || maps.Equal(a, b) {
		return want
	}
	want["scanoss:pqcDateScope"] = "soonest-in-group"
	if parameter := wantParameter(refresher, winner); parameter != "" {
		want["scanoss:pqcDateParameter"] = parameter
	}
	return want
}

// wantParameter is the curve a finding states, or else its key size, or else
// its parameter set, when its dates are known and need it.
func wantParameter(refresher *pqc.Refresher, asset *entities.CryptographicAsset) string {
	c := refresher.Current(asset)
	if slices.Contains(c.NIST.Missing, "curve") || slices.Contains(c.NIST.Missing, "key_bits") {
		return ""
	}
	without, parameter := maps.Clone(asset.Metadata), ""
	for _, field := range []string{"ellipticCurve", "materialCurve", "curve", "keyLength", "materialSize", "algorithmParameterSetIdentifier"} {
		if parameter == "" {
			parameter = without[field]
		}
		delete(without, field)
	}
	if maps.Equal(ownPQC(refresher.Current(&entities.CryptographicAsset{Metadata: without})), ownPQC(c)) {
		return ""
	}
	return parameter
}

// ownPQC is a classification as the properties of a component.
func ownPQC(c *entities.PQCClassification) map[string]string {
	if c == nil {
		return map[string]string{}
	}
	own := map[string]string{"Status": c.Status, "Family": c.Family, "Deadline": strconv.Itoa(c.Deadline), "DatasetVersion": c.DatasetVersion}
	for _, d := range c.Deadlines {
		switch d.Source {
		case "NIST Transition Timelines":
			own["NISTDeprecatedAfter"], own["NISTDisallowedAfter"] = strconv.Itoa(d.DeprecatedAfter), strconv.Itoa(d.DisallowedAfter)
			own["NISTCitation"] = d.Citation
		case "CNSA 2.0":
			own["CNSAMigrateBy"], own["CNSACitation"] = strconv.Itoa(d.MigrateBy), d.Citation
		}
	}
	if n := c.NIST; n != nil {
		own["NISTStatus"], own["NISTBasis"], own["NISTURL"] = n.Status, n.Basis, n.URL
		own["NISTMissing"] = strings.Join(n.Missing, ",")
	}
	properties := map[string]string{}
	for name, value := range own {
		if value != "" && value != "0" {
			properties["scanoss:pqc"+name] = value
		}
	}
	return properties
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
