// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: GPL-2.0-only

package cli

import (
	"testing"

	"github.com/scanoss/crypto-finder/internal/entities"
	scanutil "github.com/scanoss/crypto-finder/internal/scan"
)

// A dependency's generic asset is settled where the dependency was mined, so
// only the project's own generic assets the conditioned step did not evaluate
// are left for absorption.
func TestSettledConditionedAnchor(t *testing.T) {
	t.Parallel()

	own := entities.CryptographicAsset{StartLine: 3, EndLine: 3, StartCol: 5, EndCol: 30, Rules: []entities.RuleInfo{{ID: "generic"}}}
	dependency := own
	dependency.DependencyInfo = &entities.DependencyInfo{PURL: "pkg:maven/org.example/lib@1.0.0"}
	settled := settledConditionedAnchor(scanutil.ConditionedAnchors{})
	if settled("A.java", own) {
		t.Error("own asset the step did not evaluate is settled; want it left for absorption")
	}
	if !settled("A.java", dependency) {
		t.Error("dependency asset is not settled; want the mined decision kept")
	}
}
