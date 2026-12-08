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

// Invented rules for Signature.getInstance: two by exact name, and one whose
// pattern accepts any lower-case word, so a null the set lists would satisfy
// it if null were read as a name.
const javaSignatureSetRules = `rules:
  - id: java.sig.ecdsa
    message: sig
    severity: INFO
    pattern: Signature.getInstance("SHA256withECDSA")
    metadata:
      crypto:
        assetType: algorithm
        algorithmName: ECDSA-SHA256
        parameterCondition: param[0]==SHA256withECDSA
        api: java.security.Signature.getInstance
  - id: java.sig.rsa
    message: sig
    severity: INFO
    pattern: Signature.getInstance("SHA256withRSA")
    metadata:
      crypto:
        assetType: algorithm
        algorithmName: RSA-SHA256
        parameterCondition: param[0]==SHA256withRSA
        api: java.security.Signature.getInstance
  - id: java.sig.lower
    message: sig
    severity: INFO
    pattern: Signature.getInstance("lower")
    metadata:
      crypto:
        assetType: algorithm
        algorithmName: LOWER
        parameterCondition: param[0]~=^[a-z]+$
        api: java.security.Signature.getInstance
`

// An enum accessor whose set holds a null constant and a value no rule names
// keeps the generic anchor beside the values the rules name: null names no
// algorithm, even to a condition it would satisfy. A set every value of which
// a rule names drops it.
func TestMaterializeConditionedFindings_JavaValueSetWithNull(t *testing.T) {
	t.Parallel()

	dir := writeSourceTree(t, map[string]string{
		"lib/jws/Alg.java": "package lib.jws;\npublic enum Alg {\n" +
			"    NONE(null),\n    HS256(\"HmacSHA256\"),\n    ES256(\"SHA256withECDSA\"),\n    RS256(\"SHA256withRSA\");\n" +
			"    private final String jcaName;\n    Alg(String jcaName) { this.jcaName = jcaName; }\n" +
			"    public String getJcaName() { return jcaName; }\n}\n",
		"lib/jws/Named.java": "package lib.jws;\npublic enum Named {\n" +
			"    ES256(\"SHA256withECDSA\"),\n    RS256(\"SHA256withRSA\");\n" +
			"    private final String jcaName;\n    Named(String jcaName) { this.jcaName = jcaName; }\n" +
			"    public String getJcaName() { return jcaName; }\n}\n",
		"app/Sign.java": "package app;\nimport java.security.Signature;\nimport lib.jws.Alg;\nimport lib.jws.Named;\npublic class Sign {\n" +
			"    void any(Alg alg) throws Exception { Signature.getInstance(alg.getJcaName()); }\n" +
			"    void named(Named n) throws Exception { Signature.getInstance(n.getJcaName()); }\n}\n",
	})
	graph, err := callgraph.NewBuilderForEcosystem("java", callgraph.NewJavaParser()).
		BuildFromDirectories([]callgraph.PackageDir{{Dir: dir, ImportPath: "com.app:app"}}, nil)
	if err != nil {
		t.Fatalf("BuildFromDirectories: %v", err)
	}
	rules := writeConditionedRules(t, javaSignatureSetRules)
	for _, tt := range []struct {
		match      string
		wantAnchor bool
	}{
		{"Signature.getInstance(alg.getJcaName())", true},
		{"Signature.getInstance(n.getJcaName())", false},
	} {
		report := namedValueAnchor(t, dir, "app/Sign.java", tt.match, "java.sig.dynamic", "java", "java.security.Signature.getInstance")
		MaterializeConditionedFindings(report, &engine.DepScanResult{CallGraph: graph, Ecosystem: "java", ProjectRoot: dir, RootModule: "com.app:app"}, []string{rules})
		got, anchor := specializedRules(report, "java.sig.dynamic")
		if want := []string{"java.sig.ecdsa", "java.sig.rsa"}; !slices.Equal(got, want) || anchor != tt.wantAnchor {
			t.Errorf("%s: specialized rules = %v, generic anchor = %v; want %v, %v", tt.match, got, anchor, want, tt.wantAnchor)
		}
	}
}

// The step records the anchors it evaluated, the ones whose call it found and
// decided on, so the deduplicator leaves those alone and absorbs only the rest.
func TestMaterializeConditionedFindingsTracked_RecordsEvaluatedAnchors(t *testing.T) {
	t.Parallel()

	dir := writeSourceTree(t, map[string]string{
		"lib/jws/Alg.java": "package lib.jws;\npublic enum Alg {\n" +
			"    NONE(null),\n    RS256(\"SHA256withRSA\");\n" +
			"    private final String jcaName;\n    Alg(String jcaName) { this.jcaName = jcaName; }\n" +
			"    public String getJcaName() { return jcaName; }\n}\n",
		"app/Sign.java": "package app;\nimport java.security.Signature;\nimport lib.jws.Alg;\npublic class Sign {\n" +
			"    void any(Alg alg) throws Exception { Signature.getInstance(alg.getJcaName()); }\n" +
			"    String noCall = \"Signature.getInstance\";\n}\n",
	})
	graph, err := callgraph.NewBuilderForEcosystem("java", callgraph.NewJavaParser()).
		BuildFromDirectories([]callgraph.PackageDir{{Dir: dir, ImportPath: "com.app:app"}}, nil)
	if err != nil {
		t.Fatalf("BuildFromDirectories: %v", err)
	}
	rules := writeConditionedRules(t, javaSignatureSetRules)
	for _, tt := range []struct {
		match         string
		wantEvaluated bool
	}{
		{"Signature.getInstance(alg.getJcaName())", true},
		{"\"Signature.getInstance\"", false},
	} {
		report := namedValueAnchor(t, dir, "app/Sign.java", tt.match, "java.sig.dynamic", "java", "java.security.Signature.getInstance")
		generic := report.Findings[0].CryptographicAssets[0]
		evaluated := ConditionedAnchors{}
		MaterializeConditionedFindingsTracked(report, &engine.DepScanResult{CallGraph: graph, Ecosystem: "java", ProjectRoot: dir, RootModule: "com.app:app"}, []string{rules}, evaluated)
		if got := evaluated.Evaluated(report.Findings[0].FilePath, generic); got != tt.wantEvaluated {
			t.Errorf("%s: evaluated = %v, want %v", tt.match, got, tt.wantEvaluated)
		}
	}
}

// Invented Mac rules: one matching the one-argument call, one only the call
// that names a provider. A value set specializes a call with the rules whose
// pattern takes its argument count, not every rule of the callee.
const javaMacArityRules = `rules:
  - id: java.mac.jca
    message: mac
    severity: INFO
    pattern: Mac.getInstance("HmacSHA256")
    metadata:
      crypto:
        assetType: algorithm
        algorithmName: HMAC-SHA256
        parameterCondition: param[0]==HmacSHA256
        api: javax.crypto.Mac.getInstance
  - id: java.mac.provider
    message: mac
    severity: INFO
    pattern: Mac.getInstance($ALGO, "XP")
    metadata:
      crypto:
        assetType: algorithm
        algorithmName: HMAC-SHA256
        provider: XP
        parameterCondition: param[0]==HmacSHA256
        api: javax.crypto.Mac.getInstance
`

func TestMaterializeConditionedFindings_RuleArity(t *testing.T) {
	t.Parallel()

	dir := writeSourceTree(t, map[string]string{
		"lib/MacAlg.java": "package lib;\npublic enum MacAlg {\n    M256(\"HmacSHA256\");\n" +
			"    private final String jcaName;\n    MacAlg(String jcaName) { this.jcaName = jcaName; }\n" +
			"    public String getJcaName() { return jcaName; }\n}\n",
		"app/Use.java": "package app;\nimport javax.crypto.Mac;\nimport lib.MacAlg;\npublic class Use {\n" +
			"    void plain(MacAlg a) throws Exception { Mac.getInstance(a.getJcaName()); }\n" +
			"    void provider(MacAlg a) throws Exception { Mac.getInstance(a.getJcaName(), \"XP\"); }\n}\n",
	})
	graph, err := callgraph.NewBuilderForEcosystem("java", callgraph.NewJavaParser()).
		BuildFromDirectories([]callgraph.PackageDir{{Dir: dir, ImportPath: "com.app:app"}}, nil)
	if err != nil {
		t.Fatalf("BuildFromDirectories: %v", err)
	}
	rules := writeConditionedRules(t, javaMacArityRules)
	for match, want := range map[string]string{
		"Mac.getInstance(a.getJcaName())":       "java.mac.jca",
		`Mac.getInstance(a.getJcaName(), "XP")`: "java.mac.provider",
	} {
		report := namedValueAnchor(t, dir, "app/Use.java", match, "java.mac.dynamic", "java", "javax.crypto.Mac.getInstance")
		MaterializeConditionedFindings(report, &engine.DepScanResult{CallGraph: graph, Ecosystem: "java", ProjectRoot: dir, RootModule: "com.app:app"}, []string{rules})
		if got, _ := specializedRules(report, "java.mac.dynamic"); !slices.Equal(got, []string{want}) {
			t.Errorf("%s: specialized rules = %v, want [%s]", match, got, want)
		}
	}
}
