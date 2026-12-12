// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: GPL-2.0-only

package cryptokb_test

import (
	"testing"

	"github.com/scanoss/reach/callgraph/contracts"

	"github.com/scanoss/crypto-finder/pkg/cryptokb"
)

func TestPublicCryptoKB(t *testing.T) {
	cryptokb.Install()

	hints := cryptokb.Hints()
	if hints.JavaWildcardTypePackages["Cipher"] != "javax.crypto" {
		t.Fatalf("expected Cipher wildcard hint, got %+v", hints.JavaWildcardTypePackages)
	}
	if _, ok := hints.InferenceTriggerTypes["Key"]; !ok {
		t.Fatalf("expected Key inference trigger hint, got %+v", hints.InferenceTriggerTypes)
	}

	for _, eco := range []string{"c", "cpp", "go", "java", "node", "python", "rust"} {
		kb, err := cryptokb.Load(eco)
		if err != nil {
			t.Fatalf("Load(%q): %v", eco, err)
		}
		if kb == nil {
			t.Fatalf("Load(%q) returned nil", eco)
		}
		if _, err := contracts.LoadFS(cryptokb.FS(), eco); err != nil {
			t.Fatalf("LoadFS(%q): %v", eco, err)
		}
	}
}
