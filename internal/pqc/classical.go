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

package pqc

import (
	"strings"

	pqcdataset "github.com/scanoss/crypto-pqc-dataset"

	"github.com/scanoss/crypto-finder/internal/entities"
)

// ClassifyClassical gives an asset's classical security from its metadata:
// broken, deprecated, acceptable or unassessed, independent of its PQC
// status. It returns nil when the metadata names no algorithm. The dataset
// reads the key size from keyLength or materialSize, the fields the rules
// emit, and never guesses one: an RSA finding without it is unassessed with
// key_bits missing.
func ClassifyClassical(metadata map[string]string) *entities.ClassicalAssessment {
	if !pqcdataset.NamesAlgorithm(metadata) {
		return nil
	}
	a, _ := pqcdataset.ClassifyClassical(metadata)
	out := &entities.ClassicalAssessment{
		Status: string(a.Status), Family: a.Family, DecidedBy: a.Family, Reason: a.Reason, DatasetVersion: a.DatasetVersion,
	}
	if a.Component != "" {
		out.DecidedBy = a.Component
	}
	for _, c := range a.Citations {
		out.Citations = append(out.Citations, entities.ClassicalCitation(c))
	}
	for _, f := range a.Missing {
		out.Missing = append(out.Missing, string(f))
	}
	return out
}

// CurrentClassical returns an asset's classical assessment: the one it
// carries when this binary's dataset version or a newer one produced it,
// recomputed from the metadata otherwise (a report from before schema 1.11
// carries none).
func CurrentClassical(asset *entities.CryptographicAsset) *entities.ClassicalAssessment {
	if asset.Classical != nil && compareVersions(asset.Classical.DatasetVersion, pqcdataset.Version()) >= 0 {
		return withDecidedBy(asset.Classical, asset.Metadata)
	}
	return ClassifyClassical(asset.Metadata)
}

// withDecidedBy fills decided_by on an assessment written before the field
// existed, when this dataset version gives the same verdict.
func withDecidedBy(a *entities.ClassicalAssessment, metadata map[string]string) *entities.ClassicalAssessment {
	if a.DecidedBy != "" || a.DatasetVersion != pqcdataset.Version() {
		return a
	}
	now := ClassifyClassical(metadata)
	if now == nil || now.Status != a.Status || now.Family != a.Family {
		return a
	}
	out := *a
	out.DecidedBy = now.DecidedBy
	return &out
}

// classicalRank orders statuses from least to most severe, as the dataset
// does: a cited deprecation ranks above unassessed.
var classicalRank = map[string]int{"acceptable": 0, "unassessed": 1, "deprecated": 2, "broken": 3}

// WorseClassical returns the more severe of two assessments, a when they rank
// the same. A nil assessment (no algorithm named) yields to any other, and a
// status the ranking does not know to a known one.
func WorseClassical(a, b *entities.ClassicalAssessment) *entities.ClassicalAssessment {
	if b == nil {
		return a
	}
	if a == nil {
		return b
	}
	rankA, okA := classicalRank[a.Status]
	rankB, okB := classicalRank[b.Status]
	if okB && (!okA || rankB > rankA) {
		return b
	}
	return a
}

// ClassicalProperties flattens a classical assessment into CBOM properties,
// in a stable order, named like the PQC ones: scanoss:classicalStatus,
// scanoss:classicalFamily, scanoss:classicalDecidedBy, scanoss:classicalReason, one
// scanoss:classicalCitation per source ("document, section <url>"),
// scanoss:classicalMissing (comma-separated facts) and
// scanoss:classicalDatasetVersion.
func ClassicalProperties(a *entities.ClassicalAssessment) []Property {
	if a == nil {
		return nil
	}
	const prefix = "scanoss:classical"
	props := []Property{{prefix + "Status", a.Status}}
	add := func(key, value string) {
		if value != "" {
			props = append(props, Property{prefix + key, value})
		}
	}
	add("Family", a.Family)
	add("DecidedBy", a.DecidedBy)
	add("Reason", a.Reason)
	for _, c := range a.Citations {
		add("Citation", citationText(c))
	}
	add("Missing", strings.Join(a.Missing, ","))
	return append(props, Property{prefix + "DatasetVersion", a.DatasetVersion})
}

// citationText writes a citation as one property value.
func citationText(c entities.ClassicalCitation) string {
	text := c.Document
	if c.Section != "" {
		text += ", " + c.Section
	}
	if c.URL != "" {
		text += " <" + c.URL + ">"
	}
	return text
}
