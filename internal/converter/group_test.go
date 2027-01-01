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

package converter

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	cdx "github.com/CycloneDX/cyclonedx-go"

	"github.com/scanoss/crypto-finder/internal/entities"
	"github.com/scanoss/crypto-finder/internal/pqc"
)

// groupCase is a group of findings that becomes one component. The first
// finding has the soonest dates, when any is vulnerable.
type groupCase struct {
	findings  []map[string]string
	mixed     bool
	parameter string // of the finding with the soonest dates
	oid       string
}

// TestGroupedComponent converts each group in every order, also with its last
// finding found twice, and compares the whole component in CycloneDX 1.7 and
// 1.6. With a vulnerable finding the PQC properties never depend on the order;
// without one they are those of the first finding. All others come from the
// findings in report order, and only the parameter leaves a mixed component.
func TestGroupedComponent(t *testing.T) {
	t.Parallel()
	finding := func(name, family string, more ...string) map[string]string {
		m := map[string]string{"assetType": "algorithm", "algorithmPrimitive": "signature", "algorithmName": name, "algorithmFamily": family}
		for i := 0; i < len(more); i += 2 {
			if m[more[i]] = more[i+1]; more[i+1] == "" {
				delete(m, more[i])
			}
		}
		return m
	}
	ecdsa := func(curve string, more ...string) map[string]string {
		return finding("ECDSA", "ECDSA", append([]string{"ellipticCurve", curve, "algorithmParameterSetIdentifier", curve, "operation", "sign"}, more...)...)
	}
	rsa := func(bits, operation string) map[string]string {
		return finding("RSA-SHA256", "", "keyLength", bits, "algorithmParameterSetIdentifier", bits, "operation", operation, "algorithmPadding", "pkcs1v15")
	}
	setOnly := func(curve string) map[string]string {
		return finding("ECDSA", "ECDSA", "algorithmParameterSetIdentifier", curve)
	}
	exchange := func(family, curve string) map[string]string {
		return finding("exchange", family, "algorithmPrimitive", "key-agree", "ellipticCurve", curve)
	}
	pkcs1 := finding("RSA-PKCS1-1.5", "", "algorithmPrimitive", "pke")
	verify := finding("RSA-PKCS1-1.5", "RSASSA-PKCS1", "operation", "verify")
	// No dates, so no marker, and the component keeps its parameter set.
	unknown, hybrid := exchange("", ""), exchange("X25519MLKEM768", "")
	unknown["algorithmParameterSetIdentifier"], hybrid["algorithmParameterSetIdentifier"] = "512", "768"
	eddsa := finding("EC", "EdDSA", "ellipticCurve", "Ed25519", "algorithmParameterSetIdentifier", "Ed25519", "operation", "keygen")
	ecP256 := finding("EC", "ECDSA", "ellipticCurve", "P-256", "algorithmParameterSetIdentifier", "P-256", "operation", "keygen")
	ecP384 := finding("EC", "ECDSA", "ellipticCurve", "P-384", "algorithmParameterSetIdentifier", "P-384", "operation", "sign")
	agree := finding("EC", "ECDH", "algorithmPrimitive", "key-agree", "ellipticCurve", "nist/P-256", "operation", "generate")
	signP256 := finding("EC", "ECDSA", "ellipticCurve", "nist/P-256", "operation", "sign")
	rsaKey := func(bits string) map[string]string {
		return finding("RSA", "RSASSA-PKCS1", "keyLength", bits, "algorithmParameterSetIdentifier", bits, "operation", "keygen")
	}
	transport := finding("RSA", "RSAES-PKCS1", "algorithmPrimitive", "pke", "operation", "encrypt")
	sha512 := func(more ...string) map[string]string {
		return finding("ECDSA-SHA512", "ECDSA", append([]string{"algorithmParameterSetIdentifier", "512"}, more...)...)
	}
	cipher := func(family string) map[string]string {
		return finding("cipher", family, "algorithmPrimitive", "block-cipher", "algorithmParameterSetIdentifier", "128")
	}
	const rsaSHA256 = "1.2.840.113549.1.1.11"

	for name, tc := range map[string]groupCase{
		"P-256 with P-384":             {findings: []map[string]string{ecdsa("P-256"), ecdsa("P-384", "operation", "verify")}, mixed: true, parameter: "P-256"},
		"three curves":                 {findings: []map[string]string{ecdsa("P-256"), ecdsa("P-384"), ecdsa("P-521")}, mixed: true, parameter: "P-256"},
		"two curves tie":               {findings: []map[string]string{ecdsa("P-224"), ecdsa("P-256"), ecdsa("P-384")}, mixed: true, parameter: "P-224"},
		"equal dates, other curves":    {findings: []map[string]string{ecdsa("P-384"), ecdsa("P-521")}},
		"RSA 1024 with 2048":           {findings: []map[string]string{rsa("1024", "sign"), rsa("2048", "verify")}, mixed: true, parameter: "1024", oid: rsaSHA256},
		"three RSA sizes":              {findings: []map[string]string{rsa("1024", "sign"), rsa("2048", "verify"), rsa("4096", "keygen")}, mixed: true, parameter: "1024", oid: rsaSHA256},
		"inferred with exact":          {findings: []map[string]string{ecdsa(""), ecdsa("P-256")}, mixed: true},
		"inferred, exact and later":    {findings: []map[string]string{ecdsa(""), ecdsa("P-256"), ecdsa("P-384")}, mixed: true},
		"RSA 2048 with 3072":           {findings: []map[string]string{rsa("2048", "sign"), rsa("3072", "verify")}, oid: rsaSHA256},
		"EdDSA with ECDSA":             {findings: []map[string]string{ecP256, eddsa}, mixed: true, parameter: "P-256"},
		"EdDSA, ECDSA and later":       {findings: []map[string]string{ecP256, eddsa, ecP384}, mixed: true, parameter: "P-256"},
		"RSA key with transport":       {findings: []map[string]string{transport, rsaKey("1024")}, mixed: true},
		"RSA key, transport and later": {findings: []map[string]string{transport, rsaKey("1024"), rsaKey("2048")}, mixed: true},
		"equal dates, other family":    {findings: []map[string]string{agree, signP256}, mixed: true, parameter: "nist/P-256"},
		"other family and later":       {findings: []map[string]string{agree, signP256, ecP384}, mixed: true, parameter: "nist/P-256"},
		"digest size, unknown curve":   {findings: []map[string]string{sha512(), sha512("ellipticCurve", "nist/P-521")}, mixed: true, oid: "1.2.840.10045.4.3.4"},
		"missing facts":                {findings: []map[string]string{pkcs1, verify}, mixed: true},
		"dated with undated":           {findings: []map[string]string{exchange("ECDH", "P-384"), exchange("ECDH", "X25519")}, mixed: true, parameter: "P-384"},
		"dated, hybrid, unclassified":  {findings: []map[string]string{exchange("ECDH", "P-384"), exchange("", ""), exchange("X25519MLKEM768", "")}, mixed: true, parameter: "P-384"},
		"unassessed with hybrid":       {findings: []map[string]string{unknown, hybrid}},
		"unassessed, hybrid and other": {findings: []map[string]string{unknown, hybrid, exchange("AES", "")}},
		"DES with AES":                 {findings: []map[string]string{cipher("DES"), cipher("AES")}},
		"DES, AES and Camellia":        {findings: []map[string]string{cipher("DES"), cipher("AES"), cipher("CAMELLIA")}},
		"AES with unassessed":          {findings: []map[string]string{cipher("AES"), cipher("")}},
		"DES, AES and unassessed":      {findings: []map[string]string{cipher("DES"), cipher("AES"), cipher("")}},
		"AES, unassessed and ECDSA":    {findings: []map[string]string{finding("cipher", "ECDSA", "ellipticCurve", "P-256"), cipher("AES"), cipher("")}, mixed: true, parameter: "P-256"},
		"soonest has no primitive":     {findings: []map[string]string{ecdsa("P-256", "algorithmPrimitive", ""), ecdsa("P-384")}, mixed: true, parameter: "P-256"},
		"one curve, two parameter IDs": {findings: []map[string]string{setOnly("P-256"), setOnly("secp256r1")}},
		"one curve, two spellings":     {findings: []map[string]string{ecdsa("P-256"), ecdsa("secp256r1")}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			findings := make([]entities.Finding, 0, len(tc.findings)+1)
			for i, metadata := range append(tc.findings, tc.findings[len(tc.findings)-1]) {
				findings = append(findings, entities.Finding{FilePath: fmt.Sprintf("src/%d.go", i), Language: "go", CryptographicAssets: []entities.CryptographicAsset{{
					StartLine: i + 1, EndLine: i + 1, Match: "call()", Status: "pending", Metadata: metadata,
					Rules: []entities.RuleInfo{{ID: fmt.Sprintf("test.rule-%d", i), Message: "test", Severity: "INFO"}},
				}}})
			}
			for _, order := range slices.Concat(orders(findings[:len(tc.findings)]), orders(findings)) {
				bom, err := NewConverter().Convert(preparedReport(t, &entities.InterimReport{Findings: order}))
				if err != nil {
					t.Fatal(err)
				}
				want := []cdx.Component{}
				if order[0].CryptographicAssets[0].Metadata["algorithmPrimitive"] != "" { // else skipped, whatever follows
					want = append(want, tc.component(&findings[0], order))
				}
				for i := range min(len(want), len(*bom.Components)) {
					want[i].BOMRef = (*bom.Components)[i].BOMRef // random
				}
				wantBOM := *bom
				wantBOM.Components = &want
				if got, want := componentsJSON(t, bom), componentsJSON(t, &wantBOM); got != want {
					t.Fatalf("component\n%s\nwant\n%s", got, want)
				}
			}
		})
	}
}

// component is what the group must give in this order.
func (tc *groupCase) component(soonest *entities.Finding, order []entities.Finding) cdx.Component {
	first := order[0].CryptographicAssets[0].Metadata
	algorithm := &cdx.CryptoAlgorithmProperties{
		Primitive: cdx.CryptoPrimitive(first["algorithmPrimitive"]), Padding: cdx.CryptoPadding(first["algorithmPadding"]),
		ExecutionEnvironment: "software-plain-ram", ImplementationPlatform: "x86_64",
	}
	if !tc.mixed {
		algorithm.ParameterSetIdentifier = first["algorithmParameterSetIdentifier"]
	}
	var properties []cdx.Property
	add := func(name, value string) {
		if value != "" {
			properties = append(properties, cdx.Property{Name: name, Value: value})
		}
	}
	if family := first["algorithmFamily"]; family == "X25519MLKEM768" { // no CycloneDX family
		add("scanoss:algorithmFamily", family)
	} else {
		algorithm.AlgorithmFamily = family
	}

	var functions []string
	var classical *entities.ClassicalAssessment
	var refresher pqc.Refresher
	evidence := &cdx.Evidence{Occurrences: &[]cdx.EvidenceOccurrence{}, Identity: &cdx.EvidenceIdentityChoice{Identities: &[]cdx.EvidenceIdentity{}}}
	sure := float32(1)
	for i := range order {
		asset := &order[i].CryptographicAssets[0]
		if f := asset.Metadata["operation"]; f != "" && !slices.Contains(functions, f) {
			functions = append(functions, f)
		}
		classical = pqc.WorseClassical(classical, refresher.CurrentClassical(asset))
		*evidence.Occurrences = append(*evidence.Occurrences, cdx.EvidenceOccurrence{Location: order[i].FilePath, Line: &asset.StartLine, AdditionalContext: "scanoss:match,call()"})
		*evidence.Identity.Identities = append(*evidence.Identity.Identities, cdx.EvidenceIdentity{
			Field: cdx.EvidenceIdentityFieldTypeName, Confidence: &sure,
			Methods: &[]cdx.EvidenceIdentityMethod{{Technique: cdx.EvidenceIdentityTechniqueSourceCodeAnalysis, Confidence: &sure, Value: "scanoss:ruleid," + asset.Rules[0].ID}},
		})
	}
	slices.SortFunc(*evidence.Occurrences, func(a, b cdx.EvidenceOccurrence) int { return strings.Compare(a.Location, b.Location) })
	// A single function is written only when the first finding states it.
	if len(functions) > 0 && first["operation"] != "" {
		add("scanoss:cryptoFunction", strings.Join(functions, ","))
		algorithm.CryptoFunctions = &[]cdx.CryptoFunction{}
		for _, f := range functions {
			*algorithm.CryptoFunctions = append(*algorithm.CryptoFunctions, cdx.CryptoFunction(f))
		}
	}

	shown := refresher.Current(&soonest.CryptographicAssets[0])
	if shown.Status != "vulnerable" {
		shown = refresher.Current(&order[0].CryptographicAssets[0])
	}
	for _, p := range pqc.Properties(shown) {
		add(p.Name, p.Value)
	}
	if tc.mixed {
		add("scanoss:pqcDateScope", "soonest-in-group")
		add("scanoss:pqcDateParameter", tc.parameter)
	}
	for _, p := range pqc.ClassicalProperties(classical) {
		add(p.Name, p.Value)
	}
	return cdx.Component{
		Type: cdx.ComponentTypeCryptographicAsset, Name: first["algorithmName"], Properties: &properties, Evidence: evidence,
		CryptoProperties: &cdx.CryptoProperties{AssetType: cdx.CryptoAssetTypeAlgorithm, OID: tc.oid, AlgorithmProperties: algorithm},
	}
}

// componentsJSON is the components of a BOM in CycloneDX 1.7 and 1.6.
func componentsJSON(t *testing.T, bom *cdx.BOM) string {
	t.Helper()
	current, err := json.Marshal(bom)
	if err != nil {
		t.Fatal(err)
	}
	older, err := EncodeJSONVersion(bom, cdx.SpecVersion1_6, "")
	if err != nil {
		t.Fatal(err)
	}
	return string(current) + "\n" + string(older)
}

// orders returns every order of items.
func orders[T any](items []T) [][]T {
	if len(items) < 2 {
		return [][]T{items}
	}
	var all [][]T
	for i, item := range items {
		for _, rest := range orders(slices.Concat(items[:i], items[i+1:])) {
			all = append(all, append([]T{item}, rest...))
		}
	}
	return all
}

func TestOmitParameter(t *testing.T) {
	t.Parallel()
	for oid, want := range map[string]string{"2.16.840.1.101.3.4.1.46": "", "1.2.840.113549.1.1.11": "1.2.840.113549.1.1.11"} {
		component := &cdx.Component{
			CryptoProperties: &cdx.CryptoProperties{OID: oid, AlgorithmProperties: &cdx.CryptoAlgorithmProperties{ParameterSetIdentifier: "256", Mode: "gcm"}},
			Properties:       &[]cdx.Property{{Name: "scanoss:curve", Value: "P-256"}, {Name: "scanoss:materialAlgorithm", Value: "EC"}},
		}
		omitParameter(component)
		if c := component.CryptoProperties; c.OID != want || c.AlgorithmProperties.ParameterSetIdentifier != "" || c.AlgorithmProperties.Mode != "gcm" {
			t.Errorf("%s: crypto properties = %+v, %+v", oid, c, c.AlgorithmProperties)
		}
		if p := propertyValues(component); len(p) != 1 || p["scanoss:materialAlgorithm"] != "EC" {
			t.Errorf("%s: properties = %v", oid, p)
		}
	}
}
