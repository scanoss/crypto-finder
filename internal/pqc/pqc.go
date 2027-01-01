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
	"encoding/json"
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
	f := finding{fields: asset.Metadata, purl: asset.PURL}
	if data, err := json.Marshal(asset.Metadata); err == nil { // a map of strings always encodes
		f.metadata = data
	}
	if d := asset.DependencyInfo; d != nil {
		f.library = &reachpqc.Dependency{Module: d.Module, Version: d.Version, Purl: d.PURL}
	}
	return f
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

// Sooner returns the classification whose NIST dates come first, a when they
// come together: what NIST disallows already, then the earliest year, an exact
// date before an inferred one of the same year. Only vulnerable assets have
// dates, so one comes before any other, and a stands when neither is.
func Sooner(a, b *entities.PQCClassification) *entities.PQCClassification {
	if !vulnerable(b) {
		return a
	}
	if !vulnerable(a) {
		return b
	}
	yearA, yearB := nistYear(a), nistYear(b)
	if yearB < yearA || (yearB == yearA && inferred(a) && !inferred(b)) {
		return b
	}
	return a
}

// nistYear is the first year of an asset's NIST dates, for ordering: 0 when
// NIST disallows it already, and after every year when NIST gives it none.
func nistYear(c *entities.PQCClassification) int {
	const never = 1 << 30
	if c.NIST == nil {
		return never
	}
	if c.NIST.Status == schema.NISTDisallowed {
		return 0
	}
	for _, d := range c.Deadlines {
		if d.Source != pqcdataset.SourceNISTTransitions {
			continue
		}
		if d.DeprecatedAfter != 0 {
			return d.DeprecatedAfter
		}
		if d.DisallowedAfter != 0 {
			return d.DisallowedAfter
		}
	}
	return never
}

func vulnerable(c *entities.PQCClassification) bool {
	return c != nil && c.Status == string(pqcdataset.Vulnerable)
}

func inferred(c *entities.PQCClassification) bool {
	return c.NIST != nil && c.NIST.Basis == schema.BasisInferred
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
