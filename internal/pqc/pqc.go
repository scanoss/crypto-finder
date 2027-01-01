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

// Package pqc writes the shared PQC dataset's post-quantum classification and
// classical security assessment onto scan output.
package pqc

import (
	"cmp"
	"encoding/json"
	"maps"
	"slices"
	"strconv"
	"strings"

	pqcdataset "github.com/scanoss/crypto-pqc-dataset"
	reachpqc "github.com/scanoss/reach/cryptoreach/pqc"
	"github.com/scanoss/reach/cryptoreach/schema"

	"github.com/scanoss/crypto-finder/internal/entities"
	"github.com/scanoss/crypto-finder/internal/oid"
)

// A Refresher classifies the assets of one report, each distinct metadata
// once. The zero value is ready to use, by one goroutine at a time.
type Refresher struct {
	blocks reachpqc.Refresher
}

// Current returns an asset's classification: the one it carries when this
// binary's dataset version or a newer one produced it and its NIST dates are
// the asset's own, recomputed from the metadata otherwise.
func (r *Refresher) Current(asset *entities.CryptographicAsset) *entities.PQCClassification {
	return classify(r, asset.PQC, findingOf(asset))
}

// finding is what reach reads of an asset.
type finding struct {
	fields   map[string]string
	metadata json.RawMessage // fields, as a report holds them
	purl     string
	library  *reachpqc.Dependency // nil in the project's own code
}

func findingOf(asset *entities.CryptographicAsset) finding {
	f := finding{fields: asset.Metadata, metadata: encode(asset.Metadata), purl: asset.PURL}
	if d := asset.DependencyInfo; d != nil {
		f.library = &reachpqc.Dependency{Module: d.Module, Version: d.Version, Purl: d.PURL}
	}
	return f
}

func encode(fields map[string]string) json.RawMessage {
	data, err := json.Marshal(fields)
	if err != nil { // a map of strings always encodes
		return nil
	}
	return data
}

// classify is Current for a finding that carries the block mined. One that
// carries none and names no algorithm is a TLS finding or nothing: a project
// that configures no key-exchange groups offers those of its library's version.
func classify(r *Refresher, mined *entities.PQCClassification, f finding) *entities.PQCClassification {
	c := r.blocks.Current(reachpqc.FromSchema(mined), f.metadata, f.purl, f.library)
	if c == nil {
		c = reachpqc.ClassifyTLSDefaults(f.fields, f.purl, f.library)
	}
	return c.ToSchema()
}

// CompareSoonest orders whole classifications for a component that groups
// several findings and shows one of them: negative when a comes first, zero
// only when the two are equal. The soonest NIST dates come first, then the
// classification with more missing facts, since its dates are the less
// certain. The remaining fields only make the order total, so that the one
// shown never depends on the order of the findings.
func CompareSoonest(a, b *entities.PQCClassification) int {
	if a == nil || b == nil {
		return cmp.Compare(boolInt(a == nil), boolInt(b == nil))
	}
	nistA, nistB := nistOf(a), nistOf(b)
	firstA, lastA := nistYears(a)
	firstB, lastB := nistYears(b)
	return cmp.Or(
		cmp.Compare(statusRank(a.Status), statusRank(b.Status)),
		cmp.Compare(firstA, firstB),
		cmp.Compare(lastA, lastB),
		cmp.Compare(len(nistB.Missing), len(nistA.Missing)),
		cmp.Compare(a.Deadline, b.Deadline),
		strings.Compare(a.Status, b.Status),
		strings.Compare(a.Family, b.Family),
		slices.CompareFunc(a.Deadlines, b.Deadlines, compareDeadline),
		cmp.Compare(boolInt(a.NIST == nil), boolInt(b.NIST == nil)),
		strings.Compare(nistA.Status, nistB.Status),
		strings.Compare(nistA.Basis, nistB.Basis),
		slices.Compare(nistA.Missing, nistB.Missing),
		strings.Compare(nistA.URL, nistB.URL),
		strings.Compare(a.DatasetVersion, b.DatasetVersion),
	)
}

func compareDeadline(a, b entities.PQCDeadline) int {
	return cmp.Or(
		strings.Compare(a.Source, b.Source),
		cmp.Compare(a.DeprecatedAfter, b.DeprecatedAfter),
		cmp.Compare(a.DisallowedAfter, b.DisallowedAfter),
		cmp.Compare(a.MigrateBy, b.MigrateBy),
		strings.Compare(a.Citation, b.Citation),
	)
}

// statusRank puts a vulnerable asset, the only kind with dates, before one
// that could not be assessed, and that before any other.
func statusRank(status string) int {
	switch status {
	case string(pqcdataset.Vulnerable):
		return 0
	case string(pqcdataset.Unassessed):
		return 1
	default:
		return 2
	}
}

// nistYears are the first and last year of an asset's NIST dates, for
// ordering: 0 when NIST disallows it already, and after every year when NIST
// gives it none.
func nistYears(c *entities.PQCClassification) (first, last int) {
	const never = 1 << 30
	if c.NIST == nil {
		return never, never
	}
	if c.NIST.Status == schema.NISTDisallowed {
		return 0, 0
	}
	for _, d := range c.Deadlines {
		if d.Source == pqcdataset.SourceNISTTransitions {
			last = cmp.Or(d.DisallowedAfter, never)
			return cmp.Or(d.DeprecatedAfter, last), last
		}
	}
	return never, never
}

// Same reports whether two classifications say the same, whichever dataset
// versions they come from.
func Same(a, b *entities.PQCClassification) bool {
	if a == nil || b == nil {
		return a == b
	}
	x, y := *a, *b
	x.DatasetVersion, y.DatasetVersion = "", ""
	return CompareSoonest(&x, &y) == 0
}

// parameterFields state an asset's curve, key size or parameter set.
var parameterFields = []string{
	"ellipticCurve", "materialCurve", "curve", "keyLength", "materialSize", "algorithmParameterSetIdentifier",
}

// DateParameter returns the curve or key size that gives an asset its
// classification c, as the asset states it. It is empty when none does: the
// curve or size is unknown, or the dates do not depend on it, as on RSA key
// transport. So it never is the digest size in a parameter set.
func (r *Refresher) DateParameter(asset *entities.CryptographicAsset, c *entities.PQCClassification) string {
	return dateParameter(r, c, findingOf(asset))
}

func dateParameter(r *Refresher, c *entities.PQCClassification, f finding) string {
	if c == nil {
		return ""
	}
	missing := nistOf(c).Missing
	if slices.Contains(missing, string(pqcdataset.FactCurve)) || slices.Contains(missing, string(pqcdataset.FactKeyBits)) {
		return ""
	}
	stated := f.fields
	with := func(field string) *entities.PQCClassification {
		f.fields = maps.Clone(stated)
		for _, other := range parameterFields {
			if other != field {
				delete(f.fields, other)
			}
		}
		f.metadata = encode(f.fields)
		return classify(r, nil, f)
	}
	if Same(with(""), c) {
		return ""
	}
	for _, field := range parameterFields {
		if value := strings.TrimSpace(stated[field]); value != "" && Same(with(field), c) {
			return value
		}
	}
	return ""
}

// nistOf is a classification's NIST block, empty when it has none.
func nistOf(c *entities.PQCClassification) schema.PQCNISTStatus {
	if c.NIST == nil {
		return schema.PQCNISTStatus{}
	}
	return *c.NIST
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// Annotate sets the post-quantum classification and the classical security
// assessment of every asset that names an algorithm. It reads the metadata
// only: an asset derived from another one may hold a copy of its block.
func Annotate(report *oid.ResolvedReport) {
	if report == nil {
		return
	}
	r := &Refresher{}
	for i := range report.Findings {
		assets := report.Findings[i].CryptographicAssets
		for j := range assets {
			f := findingOf(&assets[j])
			assets[j].PQC = classify(r, nil, f)
			assets[j].Classical = assess(r, nil, f)
		}
	}
}

// Property is one CBOM property of a classification.
type Property struct {
	Name  string
	Value string
}

// sourceKeys names the CBOM properties of each source's schedule; a source
// the dataset adds later is reported through the earliest deadline only, and
// NIST's superseded IR 8547 dates are never written.
var sourceKeys = map[string]struct{ deprecatedAfter, disallowedAfter, migrateBy, citation string }{
	pqcdataset.SourceNISTTransitions: {deprecatedAfter: "NISTDeprecatedAfter", disallowedAfter: "NISTDisallowedAfter", citation: "NISTCitation"},
	pqcdataset.SourceCNSA2:           {migrateBy: "CNSAMigrateBy", citation: "CNSACitation"},
}

// Properties flattens a classification into CBOM properties, in a stable
// order, since CycloneDX properties are flat name-value pairs.
func Properties(c *entities.PQCClassification) []Property {
	if c == nil {
		return nil
	}
	const prefix = "scanoss:pqc"
	props := []Property{{prefix + "Status", c.Status}}
	add := func(key, value string) {
		if key != "" && value != "" && value != "0" {
			props = append(props, Property{prefix + key, value})
		}
	}
	add("Family", c.Family)
	add("Deadline", strconv.Itoa(c.Deadline))
	for _, d := range c.Deadlines {
		keys, known := sourceKeys[d.Source]
		if !known {
			continue
		}
		add(keys.deprecatedAfter, strconv.Itoa(d.DeprecatedAfter))
		add(keys.disallowedAfter, strconv.Itoa(d.DisallowedAfter))
		add(keys.migrateBy, strconv.Itoa(d.MigrateBy))
		add(keys.citation, d.Citation)
	}
	if n := c.NIST; n != nil {
		add("NISTStatus", n.Status)
		add("NISTBasis", n.Basis)
		add("NISTMissing", strings.Join(n.Missing, ","))
		add("NISTURL", n.URL)
	}
	return append(props, Property{prefix + "DatasetVersion", c.DatasetVersion})
}
