// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: GPL-2.0-only

package scan

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/scanoss/reach/callgraph"
	"github.com/scanoss/reach/graphfrag"

	"github.com/scanoss/crypto-finder/internal/engine"
	"github.com/scanoss/crypto-finder/internal/entities"
	"github.com/scanoss/crypto-finder/internal/pqc"
)

// keyLengthResult builds a Java call graph over dir and a report holding one
// finding with the given assets.
func keyLengthResult(t *testing.T, dir, file string, assets []entities.CryptographicAsset) (*entities.InterimReport, *engine.DepScanResult) {
	t.Helper()
	builder := callgraph.NewBuilderForEcosystem("java", callgraph.NewJavaParser())
	graph, err := builder.BuildFromDirectories([]callgraph.PackageDir{{Dir: dir, ImportPath: "keylen"}}, nil)
	if err != nil {
		t.Fatalf("BuildFromDirectories: %v", err)
	}
	report := &entities.InterimReport{
		Tool:     entities.ToolInfo{Name: "crypto-finder", Version: "test"},
		Findings: []entities.Finding{{FilePath: file, Language: "java", CryptographicAssets: assets}},
	}
	engine.EnsureFindingSources(report)
	engine.AssignFindingIDs(report)
	return report, &engine.DepScanResult{Report: report, CallGraph: graph, Ecosystem: "java", ProjectRoot: dir}
}

func algorithmAsset(line int, match, name string) entities.CryptographicAsset {
	return entities.CryptographicAsset{
		StartLine: line,
		EndLine:   line,
		Match:     match,
		Rules:     []entities.RuleInfo{{ID: "invented.keylen"}},
		Metadata:  map[string]string{"assetType": "algorithm", "algorithmName": name, "algorithmPrimitive": "pke"},
	}
}

// TestMaterializeResolvedKeyLength_WritesExactSizes checks that a finding
// takes the key size its supporting calls resolve, whether the rule matched
// the generator's creation or its use, and that an unresolved size is left
// out rather than guessed.
func TestMaterializeResolvedKeyLength_WritesExactSizes(t *testing.T) {
	_, testFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	dir := filepath.Join(filepath.Dir(testFile), "testdata", "jca_keygen_key_length")

	want := map[int]string{
		12: "2048", // getInstance("RSA"), sized by a later initialize(2048)
		14: "2048",
		20: "3072",
		27: "4096", // an RSA parameter spec of 4096 bits
		41: "256",  // the cipher's SecretKeySpec of new byte[32]
		48: "",     // key bytes from a parameter: unknown
		54: "",     // initialize(keyBits) from a parameter: unknown
		62: "2048", // a static final field
		69: "2048", // a final local
	}
	matches := map[int]string{
		12: `KeyPairGenerator.getInstance("RSA")`,
		41: "cipher.doFinal(new byte[0])",
		48: "cipher.doFinal(new byte[0])",
	}
	assets := make([]entities.CryptographicAsset, 0, len(want))
	for _, line := range []int{12, 14, 20, 27, 41, 48, 54, 62, 69} {
		match, ok := matches[line]
		if !ok {
			match = "generator.generateKeyPair()"
		}
		name := "RSA"
		if line == 41 || line == 48 {
			name = "AES"
		}
		assets = append(assets, algorithmAsset(line, match, name))
	}
	report, result := keyLengthResult(t, dir, "JcaKeygenUsage.java", assets)

	MaterializeResolvedKeyLength(report, result)

	for _, asset := range report.Findings[0].CryptographicAssets {
		if got := asset.Metadata["keyLength"]; got != want[asset.StartLine] {
			t.Errorf("line %d: keyLength = %q, want %q", asset.StartLine, got, want[asset.StartLine])
		}
	}
	// The size is what lets the classical assessment judge the RSA key.
	before := new(pqc.Refresher).CurrentClassical(&entities.CryptographicAsset{Metadata: map[string]string{"assetType": "algorithm", "algorithmName": "RSA", "algorithmPrimitive": "pke"}})
	after := new(pqc.Refresher).CurrentClassical(&entities.CryptographicAsset{Metadata: report.Findings[0].CryptographicAssets[0].Metadata})
	if before.Status != "unassessed" || after.Status == "unassessed" {
		t.Errorf("classical status: %q without the size, %q with it; want unassessed, then assessed", before.Status, after.Status)
	}
}

// TestMaterializeResolvedKeyLength_KeyMaterialAndRuleSizes checks that a
// generated key takes the size as materialSize, a rule's own size wins, a
// material that is not a key is left alone, and writing the size does not leak
// into an asset that shares the metadata map.
func TestMaterializeResolvedKeyLength_KeyMaterialAndRuleSizes(t *testing.T) {
	_, testFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	dir := filepath.Join(filepath.Dir(testFile), "testdata", "jca_keygen_key_length")

	material := func(line int, materialType string) entities.CryptographicAsset {
		asset := algorithmAsset(line, "generator.generateKeyPair()", "")
		asset.Metadata = map[string]string{"assetType": "related-crypto-material", "materialType": materialType, "materialAlgorithm": "RSA"}
		return asset
	}
	declared := algorithmAsset(14, "generator.generateKeyPair()", "RSA")
	declared.Metadata["keyLength"] = "1024"
	privateKey := material(20, "private-key")
	declaredKey := material(62, "public-key")
	declaredKey.Metadata["publicKeySize"] = "1024"
	salt := material(69, "salt")
	shared := algorithmAsset(27, "generator.generateKeyPair()", "RSA")
	twin := shared
	twin.StartLine, twin.EndLine = 999, 999 // no call there: stays unsized
	report, result := keyLengthResult(t, dir, "JcaKeygenUsage.java",
		[]entities.CryptographicAsset{declared, privateKey, declaredKey, salt, shared, twin})

	if n := MaterializeResolvedKeyLength(report, result); n != 2 {
		t.Errorf("assets sized = %d, want 2", n)
	}
	got := report.Findings[0].CryptographicAssets
	checks := []struct {
		index       int
		field, want string
	}{
		{0, "keyLength", "1024"},    // the rule's size
		{1, "materialSize", "3072"}, // the private key initialize(3072, random) sizes
		{1, "keyLength", ""},        // a key is sized by materialSize only
		{2, "materialSize", ""},     // the rule stated publicKeySize
		{3, "materialSize", ""},     // a salt is not a key
		{4, "keyLength", "4096"},    // its metadata map is shared with the next
		{5, "keyLength", ""},        // shares that map but has no call
	}
	for _, c := range checks {
		if v := got[c.index].Metadata[c.field]; v != c.want {
			t.Errorf("asset %d (line %d): %s = %q, want %q", c.index, got[c.index].StartLine, c.field, v, c.want)
		}
	}
}

// TestMaterializeResolvedKeyLength_DisagreeingSizesLeftOut checks that a
// generator sized twice, with two different values or with one value the
// graph cannot resolve, gets no key length.
func TestMaterializeResolvedKeyLength_DisagreeingSizesLeftOut(t *testing.T) {
	dir := t.TempDir()
	source := `package keylen;

import java.security.KeyPairGenerator;

class Resized {
    void twice() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        generator.initialize(4096);
        generator.generateKeyPair();
    }

    void unresolved(int bits) throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        generator.initialize(bits);
        generator.generateKeyPair();
    }
}
`
	if err := os.WriteFile(filepath.Join(dir, "Resized.java"), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	report, result := keyLengthResult(t, dir, "Resized.java", []entities.CryptographicAsset{
		algorithmAsset(7, `KeyPairGenerator.getInstance("RSA")`, "RSA"),
		algorithmAsset(14, `KeyPairGenerator.getInstance("RSA")`, "RSA"),
	})
	if n := MaterializeResolvedKeyLength(report, result); n != 0 {
		t.Errorf("assets sized = %d, want 0", n)
	}
	for _, asset := range report.Findings[0].CryptographicAssets {
		if v, ok := asset.Metadata["keyLength"]; ok {
			t.Errorf("line %d: keyLength = %q, want none", asset.StartLine, v)
		}
	}
}

// TestMaterializeResolvedKeyLength_ByteCountsAreConverted checks that a size
// a library takes in bytes is written in bits: lazysodium's Key.generate and
// cryptoGenericHashKeygen and the AWS KMS data-key request take 32 for a
// 256-bit key.
func TestMaterializeResolvedKeyLength_ByteCountsAreConverted(t *testing.T) {
	dir := t.TempDir()
	source := `package keylen;

import com.amazonaws.services.kms.model.GenerateDataKeyRequest;
import com.goterl.lazysodium.LazySodium;
import com.goterl.lazysodium.interfaces.GenericHash;
import com.goterl.lazysodium.utils.Key;

class Sizes {
    Key generated(LazySodium sodium) {
        return Key.generate(sodium, 32);
    }

    Key hashKey(GenericHash.Lazy hash) {
        return hash.cryptoGenericHashKeygen(32);
    }

    GenerateDataKeyRequest dataKey() {
        return new GenerateDataKeyRequest().withNumberOfBytes(32);
    }
}
`
	if err := os.WriteFile(filepath.Join(dir, "Sizes.java"), []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	report, result := keyLengthResult(t, dir, "Sizes.java", []entities.CryptographicAsset{
		algorithmAsset(10, "Key.generate(sodium, 32)", "XSalsa20-Poly1305"),
		algorithmAsset(14, "hash.cryptoGenericHashKeygen(32)", "BLAKE2b"),
		algorithmAsset(18, "new GenerateDataKeyRequest().withNumberOfBytes(32)", "AES"),
	})
	MaterializeResolvedKeyLength(report, result)
	for _, asset := range report.Findings[0].CryptographicAssets {
		if got := asset.Metadata["keyLength"]; got != "256" {
			t.Errorf("line %d: keyLength = %q, want 256 (32 bytes)", asset.StartLine, got)
		}
	}
}

// reusedGeneratorSource sizes an RSA generator, then rebinds the variable to
// an unsized Ed25519 generator; once() binds its generator once.
const reusedGeneratorSource = `package keylen;

import java.security.KeyPair;
import java.security.KeyPairGenerator;

class Reused {
    void both() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        KeyPair rsa = kpg.generateKeyPair();
        kpg = KeyPairGenerator.getInstance("Ed25519");
        KeyPair ed = kpg.generateKeyPair();
    }

    void once() throws Exception {
        KeyPairGenerator single = KeyPairGenerator.getInstance("RSA");
        single.initialize(3072);
        KeyPair kp = single.generateKeyPair();
    }
}
`

// reusedGeneratorAssets are the Ed25519 algorithm and key of both() and the
// RSA key of once().
func reusedGeneratorAssets() []entities.CryptographicAsset {
	key := func(line int, match, algorithm string) entities.CryptographicAsset {
		asset := algorithmAsset(line, match, "")
		asset.Metadata = map[string]string{"assetType": "related-crypto-material", "materialType": "private-key", "materialAlgorithm": algorithm}
		return asset
	}
	return []entities.CryptographicAsset{
		algorithmAsset(11, `KeyPairGenerator.getInstance("Ed25519")`, "Ed25519"),
		key(12, "kpg.generateKeyPair()", "Ed25519"),
		key(18, "single.generateKeyPair()", "RSA"),
	}
}

// TestMaterializeResolvedKeyLength_ReboundObjectGetsNoSize checks that a size
// set on one binding of a variable never reaches the key of another binding:
// the RSA generator's initialize(2048) must not size the Ed25519 key the
// reused variable later makes. A variable bound more than once fails closed,
// on a graph a scan builds and on one rebuilt from its fragment (annotate),
// whose rebind lines do not count a receiver's bindings: with the source the
// lines are read, without it nothing is sized.
func TestMaterializeResolvedKeyLength_ReboundObjectGetsNoSize(t *testing.T) {
	for _, path := range []struct {
		name       string
		fragment   bool
		withSource bool
		onceSized  string
	}{
		{name: "scan", withSource: true, onceSized: "3072"},
		{name: "fragment with source", fragment: true, withSource: true, onceSized: "3072"},
		{name: "fragment without source", fragment: true, onceSized: ""},
	} {
		t.Run(path.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "Reused.java"), []byte(reusedGeneratorSource), 0o600); err != nil {
				t.Fatal(err)
			}
			report, result := keyLengthResult(t, dir, "Reused.java", reusedGeneratorAssets())
			if path.fragment {
				result = fragmentRebuiltResult(t, result, report, path.withSource)
			}
			MaterializeResolvedKeyLength(report, result)
			assets := report.Findings[0].CryptographicAssets
			for _, asset := range assets[:2] {
				for _, field := range []string{"keyLength", "materialSize"} {
					if v, ok := asset.Metadata[field]; ok {
						t.Errorf("line %d: %s = %q, want none for a key of a rebound generator", asset.StartLine, field, v)
					}
				}
			}
			if got := assets[2].Metadata["materialSize"]; got != path.onceSized {
				t.Errorf("once-bound generator key: materialSize = %q, want %q", got, path.onceSized)
			}
		})
	}
}

// fragmentRebuiltResult exports result's graph as a fragment and rebuilds the
// call graph from it, as annotate does. Without withSource the graph is rebuilt
// under a root that holds no source.
func fragmentRebuiltResult(t *testing.T, result *engine.DepScanResult, report *entities.InterimReport, withSource bool) *engine.DepScanResult {
	t.Helper()
	file := filepath.Join(t.TempDir(), "fragment.json")
	if err := writeGraphFragmentJSONFile(file, result); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var doc graphfrag.GraphFragmentExport
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	doc.RestoreElided()
	doc.ExpandInternalEdges()
	if !doc.ScanMetadata.RebindLines {
		t.Fatal("fragment records no rebind lines; the case needs a fragment that does")
	}
	root := result.ProjectRoot
	if !withSource {
		root = t.TempDir()
	}
	for i := range report.Findings {
		report.Findings[i].FilePath = filepath.Join(root, "Reused.java")
	}
	return FragmentScanResult(&doc, root, report)
}
