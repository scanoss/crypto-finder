// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: GPL-2.0-only

package cli

import (
	"testing"

	"github.com/scanoss/reach/paramcondition"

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

// scan, annotate and the offline miner all join the rules through
// joinRulesOntoGraphs, so a generic anchor the conditioned step did not
// evaluate is absorbed by a native conditioned match on its call on every
// path, with or without graphs, and kept only when the caller opts out.
func TestJoinRulesOntoGraphs_AbsorbsUnevaluatedAnchor(t *testing.T) {
	t.Parallel()

	condition, err := paramcondition.Parse(`param[0]~=^SHA-?256$`)
	if err != nil {
		t.Fatal(err)
	}
	newReport := func() *entities.InterimReport {
		generic := entities.CryptographicAsset{
			StartLine: 7, EndLine: 7, StartCol: 20, EndCol: 40, Match: "getInstance(name)",
			Rules:    []entities.RuleInfo{{ID: "generic"}},
			Metadata: map[string]string{"assetType": "algorithm", "algorithmPrimitive": "hash"},
		}
		named := generic
		named.Rules = []entities.RuleInfo{{ID: "named"}}
		named.Metadata = map[string]string{"assetType": "algorithm", "algorithmName": "SHA-256", "algorithmPrimitive": "hash", "parameterCondition": condition.Raw}
		named.ParameterConditions = []paramcondition.Condition{condition}
		return &entities.InterimReport{Findings: []entities.Finding{{FilePath: "Crypto.java", CryptographicAssets: []entities.CryptographicAsset{generic, named}}}}
	}

	absorbed := newReport()
	if err := joinRulesOntoGraphs(nil, "", nil, absorbed, nil, true); err != nil {
		t.Fatal(err)
	}
	if got := absorbed.Findings[0].CryptographicAssets; len(got) != 1 || got[0].Metadata["algorithmName"] != "SHA-256" {
		t.Errorf("absorb kept %+v, want only the SHA-256 asset", got)
	}

	kept := newReport()
	if err := joinRulesOntoGraphs(nil, "", nil, kept, nil, false); err != nil {
		t.Fatal(err)
	}
	if got := len(kept.Findings[0].CryptographicAssets); got != 2 {
		t.Errorf("without absorb kept %d assets, want the generic beside the named one", got)
	}
}
