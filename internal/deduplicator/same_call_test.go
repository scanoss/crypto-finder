// Copyright 2025 SCANOSS
//
// SPDX-License-Identifier: Apache-2.0

package deduplicator

import (
	"fmt"
	"maps"
	"slices"
	"testing"

	"github.com/scanoss/reach/paramcondition"

	"github.com/scanoss/crypto-finder/internal/entities"
)

func callAsset(startCol, endCol int, ruleID string, metadata map[string]string) entities.CryptographicAsset {
	return entities.CryptographicAsset{
		StartLine: 7, EndLine: 7, StartCol: startCol, EndCol: endCol,
		Match:    "getInstance(name)",
		Rules:    []entities.RuleInfo{{ID: ruleID, Severity: "INFO"}},
		Metadata: metadata,
	}
}

func describe(assets []entities.CryptographicAsset) []string {
	out := make([]string, 0, len(assets))
	for i := range assets {
		a := &assets[i]
		ids := make([]string, 0, len(a.Rules))
		for _, r := range a.Rules {
			ids = append(ids, r.ID)
		}
		keys := slices.Sorted(maps.Keys(a.Metadata))
		pairs := make([]string, 0, len(keys))
		for _, k := range keys {
			pairs = append(pairs, k+"="+a.Metadata[k])
		}
		out = append(out, fmt.Sprintf("%d-%d %v %v", a.StartCol, a.EndCol, ids, pairs))
	}
	return out
}

func dedupFile(assets ...entities.CryptographicAsset) []string {
	report := &entities.InterimReport{Findings: []entities.Finding{{FilePath: "Crypto.java", CryptographicAssets: assets}}}
	return describe(DeduplicateInterimReport(report).Findings[0].CryptographicAssets)
}

func TestDeduplicate_SameCallSameAlgorithmPrefersSpecificRule(t *testing.T) {
	specific := callAsset(10, 20, "jca.signature.ml-dsa", map[string]string{
		"assetType": "algorithm", "algorithmName": "ML-DSA-65", "api": "Signature.getInstance",
		"parameterCondition": "param[0]==ML-DSA-65",
	})
	generic := callAsset(10, 20, "jca.signature.ml-dsa.generic", map[string]string{
		"assetType": "algorithm", "algorithmName": "ML-DSA-65", "api": "KeyPairGenerator.getInstance", "library": "JCA",
	})

	got := dedupFile(generic, specific)
	want := []string{
		"10-20 [jca.signature.ml-dsa jca.signature.ml-dsa.generic] " +
			"[algorithmName=ML-DSA-65 api=Signature.getInstance assetType=algorithm library=JCA parameterCondition=param[0]==ML-DSA-65]",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("got\n%q\nwant\n%q", got, want)
	}
}

func TestDeduplicate_UnresolvedCallMergesIntoNamedAlgorithm(t *testing.T) {
	unresolved := callAsset(30, 34, "jca.cipher.dynamic-cipher", map[string]string{
		"assetType": "algorithm", "algorithmPrimitive": "block-cipher", "api": "javax.crypto.Cipher.getInstance",
	})
	named := callAsset(30, 34, "jca.cipher.aes-gcm", map[string]string{
		"assetType": "algorithm", "algorithmName": "AES-GCM", "algorithmFamily": "AES", "algorithmPrimitive": "ae", "api": "Cipher.getInstance",
	})

	got := dedupFile(unresolved, named)
	want := []string{
		"30-34 [jca.cipher.aes-gcm jca.cipher.dynamic-cipher] " +
			"[algorithmFamily=AES algorithmName=AES-GCM algorithmPrimitive=ae api=Cipher.getInstance assetType=algorithm]",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("got\n%q\nwant\n%q", got, want)
	}
}

func TestDeduplicate_SameCallKeepsDistinctAssetsApart(t *testing.T) {
	aes := callAsset(10, 20, "aes", map[string]string{"assetType": "algorithm", "algorithmName": "AES-GCM", "api": "a"})
	des := callAsset(10, 20, "des", map[string]string{"assetType": "algorithm", "algorithmName": "DES", "api": "b"})
	unresolvedElsewhere := callAsset(25, 30, "dynamic", map[string]string{"assetType": "algorithm", "algorithmPrimitive": "hash"})
	rsa2048 := callAsset(10, 20, "keygen", map[string]string{"assetType": "related-crypto-material", "materialType": "key", "materialAlgorithm": "RSA", "materialSize": "2048"})
	rsa3072 := callAsset(10, 20, "keygen-init", map[string]string{"assetType": "related-crypto-material", "materialType": "key", "materialAlgorithm": "RSA", "materialSize": "3072"})

	got := dedupFile(aes, des, unresolvedElsewhere, rsa2048, rsa3072)
	if len(got) != 5 {
		t.Fatalf("got %d assets, want 5 distinct ones:\n%q", len(got), got)
	}
}

func TestDeduplicate_SameCallSameMaterialMerges(t *testing.T) {
	a := callAsset(10, 20, "keygen", map[string]string{"assetType": "related-crypto-material", "materialType": "key", "materialAlgorithm": "EC", "materialCurve": "secp384r1", "api": "a"})
	b := callAsset(12, 18, "keygen.generic", map[string]string{"assetType": "related-crypto-material", "materialType": "key", "materialAlgorithm": "EC", "materialCurve": "secp384r1", "api": "b"})

	got := dedupFile(a, b)
	want := []string{"10-20 [keygen keygen.generic] [api=a assetType=related-crypto-material materialAlgorithm=EC materialCurve=secp384r1 materialType=key]"}
	if !slices.Equal(got, want) {
		t.Fatalf("got\n%q\nwant\n%q", got, want)
	}
}

func TestDeduplicate_UnresolvedKeyCallAbsorbedByResolvedAssetOfAnyType(t *testing.T) {
	unresolvedKey := callAsset(10, 20, "jca.key.dynamic-keypairgenerator", map[string]string{
		"assetType": "related-crypto-material", "materialType": "key", "api": "KeyPairGenerator.getInstance",
	})
	namedKey := callAsset(10, 20, "jca.key.keypairgenerator-rsa", map[string]string{
		"assetType": "related-crypto-material", "materialType": "key", "materialAlgorithm": "RSA", "materialSize": "2048",
	})
	if got, want := dedupFile(unresolvedKey, namedKey), []string{
		"10-20 [jca.key.keypairgenerator-rsa jca.key.dynamic-keypairgenerator] " +
			"[assetType=related-crypto-material materialAlgorithm=RSA materialSize=2048 materialType=key]",
	}; !slices.Equal(got, want) {
		t.Fatalf("key: got\n%q\nwant\n%q", got, want)
	}

	namedAlgorithm := callAsset(10, 20, "jca.signature.ml-dsa.keypairgenerator", map[string]string{
		"assetType": "algorithm", "algorithmName": "ML-DSA-65", "algorithmFamily": "ML-DSA",
	})
	if got, want := dedupFile(unresolvedKey, namedAlgorithm), []string{
		"10-20 [jca.signature.ml-dsa.keypairgenerator jca.key.dynamic-keypairgenerator] " +
			"[algorithmFamily=ML-DSA algorithmName=ML-DSA-65 assetType=algorithm]",
	}; !slices.Equal(got, want) {
		t.Fatalf("algorithm: got\n%q\nwant\n%q", got, want)
	}
}

func TestDeduplicate_UnresolvedKeyCallKeptBesideUnrelatedMaterial(t *testing.T) {
	unresolvedKey := callAsset(10, 20, "jca.key.dynamic-keypairgenerator", map[string]string{
		"assetType": "related-crypto-material", "materialType": "key",
	})
	iv := callAsset(10, 20, "jca.iv.gcmparameterspec", map[string]string{
		"assetType": "related-crypto-material", "materialType": "initialization-vector",
	})
	if got := dedupFile(unresolvedKey, iv); len(got) != 2 {
		t.Fatalf("an IV does not resolve a key pair generator call, want both assets kept; got %q", got)
	}
}

func TestDeduplicate_UnresolvedCallInsideAMultiLineSpanIsKept(t *testing.T) {
	block := entities.CryptographicAsset{
		StartLine: 10, EndLine: 20, StartCol: 5, EndCol: 10,
		Rules:    []entities.RuleInfo{{ID: "jca.cipher.aes"}},
		Metadata: map[string]string{"assetType": "algorithm", "algorithmName": "AES", "algorithmPrimitive": "block-cipher"},
	}
	digest := entities.CryptographicAsset{
		StartLine: 15, EndLine: 15, StartCol: 40, EndCol: 44,
		Rules:    []entities.RuleInfo{{ID: "jca.hash.dynamic-message-digest"}},
		Metadata: map[string]string{"assetType": "algorithm", "algorithmPrimitive": "hash"},
	}
	report := &entities.InterimReport{Findings: []entities.Finding{{FilePath: "Crypto.java", CryptographicAssets: []entities.CryptographicAsset{block, digest}}}}
	if got := DeduplicateInterimReport(report).Findings[0].CryptographicAssets; len(got) != 2 {
		t.Fatalf("an unresolved call inside another rule's multi-line span is a different call, want 2 assets, got %d", len(got))
	}
}

func TestDeduplicate_SameCallMergeKeepsParsedParameterConditions(t *testing.T) {
	condition, err := paramcondition.Parse("param[0]==AES/GCM/NoPadding")
	if err != nil {
		t.Fatal(err)
	}
	conditioned := callAsset(10, 20, "jca.cipher.aes-gcm", map[string]string{
		"assetType": "algorithm", "algorithmName": "AES-GCM", "parameterCondition": condition.Raw,
	})
	conditioned.ParameterConditions = []paramcondition.Condition{condition}
	richer := callAsset(10, 20, "jca.cipher.aes-gcm-init", map[string]string{
		"assetType": "algorithm", "algorithmName": "AES-GCM", "algorithmMode": "GCM", "algorithmPrimitive": "ae", "api": "Cipher.init", "library": "JCA",
	})

	report := &entities.InterimReport{Findings: []entities.Finding{{FilePath: "Crypto.java", CryptographicAssets: []entities.CryptographicAsset{conditioned, richer}}}}
	got := DeduplicateInterimReport(report).Findings[0].CryptographicAssets
	if len(got) != 1 {
		t.Fatalf("want one merged asset, got %d", len(got))
	}
	if got[0].Metadata["parameterCondition"] != condition.Raw || len(got[0].ParameterConditions) != 1 {
		t.Fatalf("metadata condition %q and parsed conditions %v must agree", got[0].Metadata["parameterCondition"], got[0].ParameterConditions)
	}
}

func TestDeduplicate_SameNameWithDifferentKeySizeStaysSeparate(t *testing.T) {
	aes128 := callAsset(10, 20, "jca.cipher.aes-a", map[string]string{"assetType": "algorithm", "algorithmName": "AES", "keySize": "128"})
	aes256 := callAsset(10, 20, "jca.cipher.aes-b", map[string]string{"assetType": "algorithm", "algorithmName": "AES", "keySize": "256"})
	if got := dedupFile(aes128, aes256); len(got) != 2 {
		t.Fatalf("different key sizes are different assets, got %q", got)
	}
}

func TestDeduplicate_UnresolvedCallKeptBesideAssetOfAnotherPrimitive(t *testing.T) {
	// XMLCipher.doFinal with a private KEK unwraps the content key with RSA
	// and decrypts the content with the cipher the document names: two
	// assets on one call. The content cipher names no algorithm, but its
	// primitive says it is not the RSA key transport.
	content := callAsset(9, 53, "santuario.ae.decrypt-element", map[string]string{
		"assetType": "algorithm", "algorithmPrimitive": "ae", "operation": "decrypt",
	})
	keyTransport := callAsset(9, 53, "santuario.pke.decrypt-key-transport", map[string]string{
		"assetType": "algorithm", "algorithmName": "RSA", "algorithmPrimitive": "pke", "operation": "decrypt",
	})
	if got := dedupFile(content, keyTransport); len(got) != 2 {
		t.Fatalf("an ae call is not a pke algorithm, want both assets kept; got %q", got)
	}

	// new EdDSAEngine(MessageDigest.getInstance(name)): the nested digest is
	// part of the signer it is built into.
	nestedDigest := callAsset(30, 54, "jca.hash.dynamic-message-digest", map[string]string{"assetType": "algorithm", "algorithmPrimitive": "hash"})
	signer := callAsset(9, 55, "i2p-eddsa.signature.eddsa", map[string]string{
		"assetType": "algorithm", "algorithmName": "Ed25519", "algorithmPrimitive": "signature",
	})
	if got := dedupFile(nestedDigest, signer); len(got) != 1 {
		t.Fatalf("a call nested in the signer's call is part of it, want one asset; got %q", got)
	}

	for _, primitive := range []string{"", "unknown", "other"} {
		unstated := callAsset(9, 53, "dynamic", map[string]string{"assetType": "algorithm", "algorithmPrimitive": primitive})
		if got := dedupFile(unstated, keyTransport); len(got) != 1 {
			t.Fatalf("primitive %q states nothing, want it absorbed by the named asset; got %q", primitive, got)
		}
	}

	for _, pair := range [][2]string{
		{"block-cipher", "ae"},
		{"stream-cipher", "ae"},
		{"block-cipher", "key-wrap"},
		{"hash", "mac"},
		{"kdf", "hash"},
		{"signature", "pke"},
		{"key-agree", "kem"},
	} {
		unresolved := callAsset(9, 53, "dynamic", map[string]string{"assetType": "algorithm", "algorithmPrimitive": pair[0]})
		named := callAsset(9, 53, "named", map[string]string{"assetType": "algorithm", "algorithmName": "X", "algorithmPrimitive": pair[1]})
		if got := dedupFile(unresolved, named); len(got) != 1 {
			t.Fatalf("a %s call can be a %s algorithm, want one asset; got %q", pair[0], pair[1], got)
		}
	}
}

// A conditioned rule's native match names the algorithm of one value the
// argument may hold. The generic asset of the same call stays: the
// conditioned step specializes it per value and drops it only when the named
// values account for every route.
func TestDeduplicate_UnresolvedCallKeptBesideConditionedMatch(t *testing.T) {
	condition, err := paramcondition.Parse(`param[0]~=^(?<hash>SHA(?:256|384))withECDSA$`)
	if err != nil {
		t.Fatal(err)
	}
	generic := callAsset(38, 54, "jca.signature.dynamic-signature", map[string]string{
		"assetType": "algorithm", "algorithmPrimitive": "signature", "api": "java.security.Signature.getInstance",
	})
	ecdsa := callAsset(38, 54, "jca.signature.ecdsa", map[string]string{
		"assetType": "algorithm", "algorithmName": "ECDSA-SHA256", "algorithmFamily": "ECDSA", "algorithmPrimitive": "signature",
		"api": "Signature.getInstance", "parameterCondition": condition.Raw,
	})
	ecdsa.ParameterConditions = []paramcondition.Condition{condition}

	got := dedupFile(generic, ecdsa)
	want := []string{
		"38-54 [jca.signature.dynamic-signature] [algorithmPrimitive=signature api=java.security.Signature.getInstance assetType=algorithm]",
		"38-54 [jca.signature.ecdsa] [algorithmFamily=ECDSA algorithmName=ECDSA-SHA256 algorithmPrimitive=signature api=Signature.getInstance assetType=algorithm parameterCondition=" + condition.Raw + "]",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("got\n%q\nwant\n%q", got, want)
	}
}

// A scan without a call graph runs no conditioned step, so a conditioned
// rule's native match absorbs the generic asset of its call, as before.
func TestAbsorbIntoConditionedMatches(t *testing.T) {
	condition, err := paramcondition.Parse(`param[0]~=^SHA-?256$`)
	if err != nil {
		t.Fatal(err)
	}
	generic := callAsset(20, 40, "jca.hash.dynamic-message-digest", map[string]string{"assetType": "algorithm", "algorithmPrimitive": "hash"})
	sha := callAsset(20, 40, "jca.hash.sha-2", map[string]string{
		"assetType": "algorithm", "algorithmName": "SHA-256", "algorithmPrimitive": "hash", "parameterCondition": condition.Raw,
	})
	sha.ParameterConditions = []paramcondition.Condition{condition}
	report := &entities.InterimReport{Findings: []entities.Finding{{FilePath: "Crypto.java", CryptographicAssets: []entities.CryptographicAsset{generic, sha}}}}
	DeduplicateInterimReport(report)
	if got := len(report.Findings[0].CryptographicAssets); got != 2 {
		t.Fatalf("deduplication kept %d assets, want the generic beside the conditioned match", got)
	}
	AbsorbIntoConditionedMatches(report, nil)
	got := describe(report.Findings[0].CryptographicAssets)
	want := []string{"20-40 [jca.hash.sha-2 jca.hash.dynamic-message-digest] [algorithmName=SHA-256 algorithmPrimitive=hash assetType=algorithm parameterCondition=" + condition.Raw + "]"}
	if !slices.Equal(got, want) {
		t.Fatalf("got\n%q\nwant\n%q", got, want)
	}
}

// An unresolved asset the conditioned step evaluated stays beside the native
// match: the step kept it for a value it could not name.
func TestAbsorbIntoConditionedMatches_SkipsEvaluatedAnchors(t *testing.T) {
	condition, err := paramcondition.Parse(`param[0]~=^SHA-?256$`)
	if err != nil {
		t.Fatal(err)
	}
	generic := callAsset(20, 40, "jca.hash.dynamic-message-digest", map[string]string{"assetType": "algorithm", "algorithmPrimitive": "hash"})
	sha := callAsset(20, 40, "jca.hash.sha-2", map[string]string{
		"assetType": "algorithm", "algorithmName": "SHA-256", "algorithmPrimitive": "hash", "parameterCondition": condition.Raw,
	})
	sha.ParameterConditions = []paramcondition.Condition{condition}
	report := &entities.InterimReport{Findings: []entities.Finding{
		{FilePath: "Evaluated.java", CryptographicAssets: []entities.CryptographicAsset{generic, sha}},
		{FilePath: "Other.java", CryptographicAssets: []entities.CryptographicAsset{generic, sha}},
	}}
	AbsorbIntoConditionedMatches(report, func(filePath string, asset entities.CryptographicAsset) bool {
		return filePath == "Evaluated.java" && asset.Rules[0].ID == "jca.hash.dynamic-message-digest"
	})
	if got := len(report.Findings[0].CryptographicAssets); got != 2 {
		t.Errorf("evaluated finding kept %d assets, want the generic beside the conditioned match", got)
	}
	if got := len(report.Findings[1].CryptographicAssets); got != 1 {
		t.Errorf("other finding kept %d assets, want the generic absorbed", got)
	}
}

func TestProtectedKeyAndProtectionAlgorithmRemainDistinct(t *testing.T) {
	key := callAsset(10, 20, "material", map[string]string{
		"assetType": "related-crypto-material", "materialType": "key",
	})
	for _, operation := range []string{"encrypt", "keyderive"} {
		protection := callAsset(10, 20, "protection", map[string]string{
			"assetType": "algorithm", "algorithmFamily": "Example", "cryptoFunction": operation,
		})
		if got := dedupFile(key, protection); len(got) != 2 {
			t.Errorf("%s unexpectedly resolved the protected key: %v", operation, got)
		}
	}
}
