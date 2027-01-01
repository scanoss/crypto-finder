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
	"cmp"
	"encoding/json"
	"slices"
	"strings"

	pqcdataset "github.com/scanoss/crypto-pqc-dataset"

	"github.com/scanoss/crypto-finder/internal/entities"
	"github.com/scanoss/crypto-finder/internal/pqc"
)

// groupedAsset is one finding of a group that becomes one component.
type groupedAsset struct {
	finding *entities.Finding
	asset   *entities.CryptographicAsset
	pqc     *entities.PQCClassification
}

// parameterFields are the metadata fields that state a curve, a key size or a
// parameter set.
var parameterFields = []string{
	"algorithmParameterSetIdentifier", "ellipticCurve", "materialCurve", "curve",
	"keyLength", "materialSize", "publicKeySize", "privateKeySize",
}

// orderMixedGroup puts a group whose findings differ in classification or
// parameter in one fixed order, the finding with the soonest NIST dates first,
// so that the component does not depend on the order of the findings. A group
// that differs in neither keeps the order of the report. It reports whether
// the group is mixed.
func (a *Aggregator) orderMixedGroup(group []groupedAsset) bool {
	first := group[0]
	mixed := slices.ContainsFunc(group[1:], func(m groupedAsset) bool {
		return pqc.CompareSoonest(first.pqc, m.pqc) != 0 ||
			slices.ContainsFunc(parameterFields, func(field string) bool {
				return first.asset.Metadata[field] != m.asset.Metadata[field]
			})
	})
	if !mixed {
		return false
	}

	type sortable struct {
		groupedAsset
		unusable int // 1 when no component can be written from the asset
		metadata string
		rules    string
	}
	order := make([]sortable, len(group))
	for i, m := range group {
		metadata, _ := json.Marshal(m.asset.Metadata) //nolint:errcheck // a map of strings always encodes
		rules, _ := json.Marshal(m.asset.Rules)       //nolint:errcheck // plain strings always encode
		order[i] = sortable{groupedAsset: m, metadata: string(metadata), rules: string(rules)}
		if m.asset.Metadata["assetType"] == AssetTypeAlgorithm && a.algorithmMapper.validateRequiredFields(m.asset) != nil {
			order[i].unusable = 1
		}
	}
	slices.SortStableFunc(order, func(x, y sortable) int {
		return cmp.Or(
			cmp.Compare(x.unusable, y.unusable),
			pqc.CompareSoonest(x.pqc, y.pqc),
			strings.Compare(x.metadata, y.metadata),
			strings.Compare(x.asset.OID, y.asset.OID),
			cmp.Compare(x.asset.Origin, y.asset.Origin),
			strings.Compare(x.finding.FilePath, y.finding.FilePath),
			cmp.Compare(x.asset.StartLine, y.asset.StartLine),
			cmp.Compare(x.asset.EndLine, y.asset.EndLine),
			strings.Compare(x.asset.Match, y.asset.Match),
			strings.Compare(x.rules, y.rules),
		)
	})
	for i := range order {
		group[i] = order[i].groupedAsset
	}
	return true
}

// datesVary reports whether the findings of a group have different dates, or
// state different curves, key sizes or parameter sets.
func datesVary(group []groupedAsset) bool {
	first, parameter := group[0], parameterOf(group[0].asset)
	return slices.ContainsFunc(group[1:], func(m groupedAsset) bool {
		return !pqc.SameDates(first.pqc, m.pqc) || parameterOf(m.asset) != parameter
	})
}

// parameterOf is the curve or else the key size an asset states, with its
// parameter set when that says something else. Spellings of one curve, such
// as P-256 and secp256r1, give the same value.
func parameterOf(asset *entities.CryptographicAsset) string {
	field := func(names ...string) string {
		for _, name := range names {
			if value := strings.TrimSpace(asset.Metadata[name]); value != "" {
				return value
			}
		}
		return ""
	}
	set := field("algorithmParameterSetIdentifier")
	parameter := field("keyLength", "materialSize", "publicKeySize", "privateKeySize")
	if curve := field("ellipticCurve", "materialCurve", "curve"); curve != "" {
		parameter, set = curveName(curve), curveName(set)
	}
	if set != parameter {
		parameter = strings.TrimSpace(parameter + " " + set)
	}
	return parameter
}

// curveName is the dataset's name of a curve, or the value when it names none.
func curveName(value string) string {
	if curve, ok := pqcdataset.ResolveCurve(value); ok {
		return curve.Name
	}
	return value
}
