// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: GPL-2.0-only

package scan

import (
	"slices"
	"testing"

	"github.com/scanoss/reach/callgraph"

	"github.com/scanoss/crypto-finder/internal/engine"
)

// Invented rules: one per Mac algorithm and per PBKDF2 PRF, each naming the
// argument value it describes.
const javaValueSetRules = `rules:
  - id: java.mac.sha256
    message: mac
    severity: INFO
    pattern: Mac.getInstance("HmacSHA256")
    metadata:
      crypto:
        assetType: algorithm
        algorithmName: HMAC-SHA256
        parameterCondition: param[0]==HmacSHA256
        api: javax.crypto.Mac.getInstance
  - id: java.mac.sha384
    message: mac
    severity: INFO
    pattern: Mac.getInstance("HmacSHA384")
    metadata:
      crypto:
        assetType: algorithm
        algorithmName: HMAC-SHA384
        parameterCondition: param[0]==HmacSHA384
        api: javax.crypto.Mac.getInstance
  - id: java.mac.sha512
    message: mac
    severity: INFO
    pattern: Mac.getInstance("HmacSHA512")
    metadata:
      crypto:
        assetType: algorithm
        algorithmName: HMAC-SHA512
        parameterCondition: param[0]==HmacSHA512
        api: javax.crypto.Mac.getInstance
  - id: java.pbkdf2.sha256
    message: pbkdf2
    severity: INFO
    pattern: SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
    metadata:
      crypto:
        assetType: algorithm
        algorithmName: PBKDF2-SHA256
        parameterCondition: param[0]==PBKDF2WithHmacSHA256
        api: javax.crypto.SecretKeyFactory.getInstance
  - id: java.pbkdf2.sha512
    message: pbkdf2
    severity: INFO
    pattern: SecretKeyFactory.getInstance("PBKDF2WithHmacSHA512")
    metadata:
      crypto:
        assetType: algorithm
        algorithmName: PBKDF2-SHA512
        parameterCondition: param[0]==PBKDF2WithHmacSHA512
        api: javax.crypto.SecretKeyFactory.getInstance
`

// A crypto call whose algorithm is a finite set of strings, from a getter
// whose field a subclass passes up through super(...), an enum accessor over
// every constant, or a concatenation of such a set with a literal, is
// specialized once per value. An argument the fold cannot bound keeps the
// generic anchor.
func TestMaterializeConditionedFindings_JavaValueSets(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name, file, match, anchorID, api string
		wantRules                        []string
	}{
		{
			"getter through a super chain", "lib/sign/Engine.java", "Mac.getInstance(alg)", "java.mac.dynamic", "javax.crypto.Mac.getInstance",
			[]string{"java.mac.sha256", "java.mac.sha384"},
		},
		{
			"enum accessor over every constant", "app/Use.java", "Mac.getInstance(a.getJcaName())", "java.mac.dynamic", "javax.crypto.Mac.getInstance",
			[]string{"java.mac.sha256", "java.mac.sha384", "java.mac.sha512"},
		},
		{
			"concatenation with an enum accessor", "app/Use.java", `SecretKeyFactory.getInstance("PBKDF2WithHmac" + p.getName())`, "java.pbkdf2.dynamic", "javax.crypto.SecretKeyFactory.getInstance",
			[]string{"java.pbkdf2.sha256", "java.pbkdf2.sha512"},
		},
		{
			"concatenation with an unknown operand stays generic", "app/Use.java", `SecretKeyFactory.getInstance("PBKDF2WithHmac" + prf)`, "java.pbkdf2.dynamic", "javax.crypto.SecretKeyFactory.getInstance",
			nil,
		},
		{
			"unresolved field stays generic", "app/Use.java", "Mac.getInstance(h.getAlg())", "java.mac.dynamic", "javax.crypto.Mac.getInstance",
			nil,
		},
	}
	dir := writeSourceTree(t, map[string]string{
		"lib/sign/Signer.java": "package lib.sign;\npublic abstract class Signer {\n    private final String jcaName;\n" +
			"    protected Signer(String jcaName) { this.jcaName = jcaName; }\n" +
			"    public String getJcaName() { return jcaName; }\n" +
			"    public static Signer mac256(byte[] key) { return new MacSigner(\"HmacSHA256\", key); }\n" +
			"    public static Signer mac384(byte[] key) { return new MacSigner(\"HmacSHA384\", key); }\n}\n",
		"lib/sign/MacSigner.java": "package lib.sign;\nclass MacSigner extends Signer {\n    private final byte[] key;\n" +
			"    MacSigner(String jca, byte[] key) {\n        super(jca);\n        this.key = key;\n    }\n" +
			"    public byte[] sign(byte[] data) throws Exception { return Engine.mac(getJcaName(), key, data); }\n}\n",
		"lib/sign/Engine.java": "package lib.sign;\nimport javax.crypto.Mac;\nclass Engine {\n" +
			"    static byte[] mac(String alg, byte[] key, byte[] data) throws Exception {\n        return Mac.getInstance(alg).doFinal(data);\n    }\n}\n",
		"lib/alg/MacAlg.java": "package lib.alg;\npublic enum MacAlg {\n" +
			"    M256(\"HmacSHA256\"),\n    M384(\"HmacSHA384\"),\n    M512(\"HmacSHA512\");\n" +
			"    private final String jcaName;\n    MacAlg(String jcaName) { this.jcaName = jcaName; }\n" +
			"    public String getJcaName() { return jcaName; }\n}\n",
		"lib/alg/Prf.java": "package lib.alg;\npublic enum Prf {\n    S256(\"SHA256\"),\n    S512(\"SHA512\");\n" +
			"    private final String name;\n    Prf(String name) { this.name = name; }\n" +
			"    public String getName() { return name; }\n}\n",
		"lib/alg/Holder.java": "package lib.alg;\npublic class Holder {\n    private final String alg;\n" +
			"    public Holder(String alg) { this.alg = alg; }\n    public String getAlg() { return alg; }\n}\n",
		"app/Use.java": "package app;\nimport javax.crypto.Mac;\nimport javax.crypto.SecretKeyFactory;\n" +
			"import lib.alg.Holder;\nimport lib.alg.MacAlg;\nimport lib.alg.Prf;\npublic class Use {\n" +
			"    void mac(MacAlg a) throws Exception { Mac.getInstance(a.getJcaName()); }\n" +
			"    void pbkdf2(Prf p) throws Exception { SecretKeyFactory.getInstance(\"PBKDF2WithHmac\" + p.getName()); }\n" +
			"    void unknown(String prf) throws Exception { SecretKeyFactory.getInstance(\"PBKDF2WithHmac\" + prf); }\n" +
			"    void field(String alg) throws Exception { Holder h = new Holder(alg); Mac.getInstance(h.getAlg()); }\n}\n",
	})
	graph, err := callgraph.NewBuilderForEcosystem("java", callgraph.NewJavaParser()).
		BuildFromDirectories([]callgraph.PackageDir{{Dir: dir, ImportPath: "com.app:app"}}, nil)
	if err != nil {
		t.Fatalf("BuildFromDirectories: %v", err)
	}
	rules := writeConditionedRules(t, javaValueSetRules)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			report := namedValueAnchor(t, dir, tt.file, tt.match, tt.anchorID, "java", tt.api)
			MaterializeConditionedFindings(report, &engine.DepScanResult{CallGraph: graph, Ecosystem: "java", ProjectRoot: dir, RootModule: "com.app:app"}, []string{rules})
			got, anchor := specializedRules(report, tt.anchorID)
			if !slices.Equal(got, tt.wantRules) || anchor != (len(tt.wantRules) == 0) {
				t.Fatalf("specialized rules = %v, generic anchor = %v; want %v", got, anchor, tt.wantRules)
			}
		})
	}
}

// Only an exhaustive set is complete: a non-exhaustive MayValues, a runtime
// input, or alternatives holding different sets never read as one.
func TestExactValueSet(t *testing.T) {
	t.Parallel()

	set := func(exhaustive bool, values ...string) exportSourceNode {
		return exportSourceNode{Type: "EXPRESSION", mayValues: values, mayValuesExhaustive: exhaustive}
	}
	param := func(children ...exportSourceNode) exportSourceNode {
		return exportSourceNode{Type: sourceNodeTypeParameter, SourceNodes: children}
	}
	tests := []struct {
		name  string
		nodes []exportSourceNode
		want  []string
	}{
		{"exhaustive set", []exportSourceNode{set(true, `"A"`, `"B"`)}, []string{`"A"`, `"B"`}},
		{"through a parameter's agreed provenance", []exportSourceNode{param(set(true, `"A"`, `"B"`))}, []string{`"A"`, `"B"`}},
		{"the same set appended twice", []exportSourceNode{param(set(true, `"A"`, `"B"`), set(true, `"A"`, `"B"`))}, []string{`"A"`, `"B"`}},
		{"non-exhaustive values", []exportSourceNode{set(false, `"A"`, `"B"`)}, nil},
		{"different sets", []exportSourceNode{param(set(true, `"A"`), set(true, `"B"`))}, nil},
		{"a set beside an unknown source", []exportSourceNode{param(set(true, `"A"`, `"B"`), param())}, nil},
		{"a parameter no caller fills", []exportSourceNode{param()}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := exactValueSet(tt.nodes)
			if !slices.Equal(got, tt.want) || ok != (tt.want != nil) {
				t.Fatalf("exactValueSet = %v, %v; want %v", got, ok, tt.want)
			}
		})
	}
}
