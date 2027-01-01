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

	reachpqc "github.com/scanoss/reach/cryptoreach/pqc"

	"github.com/scanoss/crypto-finder/internal/entities"
)

// CurrentClassical returns an asset's classical security: broken, deprecated,
// acceptable or unassessed, independent of its PQC status. It is the
// assessment the asset carries when this binary's dataset version or a newer
// one produced it, recomputed from the metadata otherwise (a report from
// before schema 1.11 carries none), and nil when the metadata names no
// algorithm. The dataset reads the key size from keyLength or materialSize,
// the fields the rules emit, and never guesses one: an RSA finding without it
// is unassessed with key_bits missing.
func (r *Refresher) CurrentClassical(asset *entities.CryptographicAsset) *entities.ClassicalAssessment {
	return assess(r, asset.Classical, findingOf(asset))
}

// assess is CurrentClassical for a finding that carries the assessment mined.
func assess(r *Refresher, mined *entities.ClassicalAssessment, f finding) *entities.ClassicalAssessment {
	a := r.blocks.CurrentClassical(fromSchema(mined), f.metadata)
	if a == nil {
		return nil
	}
	out := &entities.ClassicalAssessment{
		Status: a.Status, Family: a.Family, DecidedBy: a.DecidedBy, Reason: a.Reason,
		Missing: a.Missing, DatasetVersion: a.DatasetVersion,
	}
	for _, c := range a.Citations {
		out.Citations = append(out.Citations, entities.ClassicalCitation(c))
	}
	return out
}

// fromSchema is a report's assessment as reach reads it.
func fromSchema(a *entities.ClassicalAssessment) *reachpqc.ClassicalAssessment {
	if a == nil {
		return nil
	}
	out := &reachpqc.ClassicalAssessment{
		Status: a.Status, Family: a.Family, DecidedBy: a.DecidedBy, Reason: a.Reason,
		Missing: a.Missing, DatasetVersion: a.DatasetVersion,
	}
	for _, c := range a.Citations {
		out.Citations = append(out.Citations, reachpqc.ClassicalCitation(c))
	}
	return out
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
