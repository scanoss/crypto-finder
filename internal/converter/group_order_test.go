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
)

// fields is the metadata of a signature finding, as key, value pairs.
func fields(pairs ...string) map[string]string {
	m := map[string]string{"assetType": "algorithm", "algorithmPrimitive": "signature"}
	for i := 0; i < len(pairs); i += 2 {
		m[pairs[i]] = pairs[i+1]
	}
	return m
}

// groupedFinding is finding number n, found by its own rule. At one site all
// findings share the file and line.
func groupedFinding(n int, metadata map[string]string, oneSite bool) entities.Finding {
	line, file := n+1, fmt.Sprintf("src/%d.go", n)
	if oneSite {
		line, file = 1, "src/all.go"
	}
	return entities.Finding{FilePath: file, Language: "go", CryptographicAssets: []entities.CryptographicAsset{{
		StartLine: line, EndLine: line, Match: fmt.Sprintf("call%d()", n), Status: "pending", Metadata: metadata,
		Rules: []entities.RuleInfo{{ID: fmt.Sprintf("test.rule-%d", n), Message: "test", Severity: "INFO"}},
	}}}
}

// onlyComponent converts findings that form one group, and returns their
// component and its JSON in CycloneDX 1.7 and 1.6 without the random bom-ref.
func onlyComponent(t *testing.T, findings ...entities.Finding) (component cdx.Component, text string) {
	t.Helper()
	data, err := json.Marshal(findings) // each conversion gets its own copy
	if err != nil {
		t.Fatal(err)
	}
	report := loadFixture(t, "all_asset_types.json")
	report.Findings = nil
	if err := json.Unmarshal(data, &report.Findings); err != nil {
		t.Fatal(err)
	}
	bom, err := NewConverter().Convert(preparedReport(t, report))
	if err != nil {
		t.Fatal(err)
	}
	if len(*bom.Components) != 1 {
		t.Fatalf("%d components, want 1", len(*bom.Components))
	}
	(*bom.Components)[0].BOMRef = "ref"
	component = (*bom.Components)[0]
	current, err := json.Marshal(component)
	if err != nil {
		t.Fatal(err)
	}
	bom.SerialNumber, bom.Metadata = "", nil
	older, err := EncodeJSONVersion(bom, cdx.SpecVersion1_6, "")
	if err != nil {
		t.Fatal(err)
	}
	return component, string(current) + "\n" + string(older)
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

// A component that groups different findings shows one of them, the one with
// the soonest dates, in every order of the findings: its parameter, primitive,
// OID and dates are those of the first finding listed here on its own.
func TestMixedGroupShowsOneFindingInEveryOrder(t *testing.T) {
	t.Parallel()
	ecdsa := func(curve string) map[string]string {
		if curve == "" {
			return fields("algorithmName", "ECDSA", "algorithmFamily", "ECDSA", "operation", "verify")
		}
		return fields("algorithmName", "ECDSA", "algorithmFamily", "ECDSA", "ellipticCurve", curve,
			"algorithmParameterSetIdentifier", curve, "operation", "sign")
	}
	rsa := func(bits string) map[string]string {
		return fields("algorithmName", "RSA", "algorithmFamily", "RSA", "keyLength", bits,
			"algorithmParameterSetIdentifier", bits, "operation", "keygen")
	}
	pkcs1 := fields("algorithmName", "RSA-PKCS1-1.5", "algorithmPrimitive", "pke")
	verify := fields("algorithmName", "RSA-PKCS1-1.5", "algorithmFamily", "RSASSA-PKCS1", "operation", "verify")
	exchange := func(name string, more ...string) map[string]string {
		return fields(append([]string{"algorithmName", "exchange", "algorithmPrimitive", "key-agree", "algorithmFamily", name}, more...)...)
	}
	noPrimitive := ecdsa("P-256")
	delete(noPrimitive, "algorithmPrimitive")

	const scope = "soonest-in-group"
	for name, tc := range map[string]struct {
		shown                                 map[string]string
		others                                []map[string]string
		status, nist, basis, missing, inScope string
	}{
		"P-384 with P-256":              {ecdsa("P-256"), []map[string]string{ecdsa("P-384")}, "vulnerable", "deprecated", "exact", "", scope},
		"three curves":                  {ecdsa("P-256"), []map[string]string{ecdsa("P-384"), ecdsa("P-521")}, "vulnerable", "deprecated", "exact", "", scope},
		"equal dates, other curves":     {ecdsa("P-384"), []map[string]string{ecdsa("P-521")}, "vulnerable", "approved", "exact", "", scope},
		"RSA 2048 with 1024":            {rsa("1024"), []map[string]string{rsa("2048")}, "vulnerable", "disallowed", "exact", "", scope},
		"three RSA sizes":               {rsa("1024"), []map[string]string{rsa("2048"), rsa("4096")}, "vulnerable", "disallowed", "exact", "", scope},
		"exact with inferred":           {ecdsa(""), []map[string]string{ecdsa("P-256")}, "vulnerable", "deprecated", "inferred", "curve", scope},
		"exact, inferred and later":     {ecdsa(""), []map[string]string{ecdsa("P-256"), ecdsa("P-384")}, "vulnerable", "deprecated", "inferred", "curve", scope},
		"equal dates, missing facts":    {pkcs1, []map[string]string{verify}, "vulnerable", "approved", "inferred", "key_bits,operation", ""},
		"missing facts twice":           {pkcs1, []map[string]string{verify, verify}, "vulnerable", "approved", "inferred", "key_bits,operation", ""},
		"vulnerable with undated":       {exchange("ECDH", "ellipticCurve", "P-384"), []map[string]string{exchange("ECDH", "ellipticCurve", "X25519")}, "vulnerable", "approved", "exact", "", scope},
		"vulnerable, hybrid and none":   {exchange("ECDH", "ellipticCurve", "P-384"), []map[string]string{exchange("X25519MLKEM768"), exchange("")}, "vulnerable", "approved", "exact", "", scope},
		"hybrid and none":               {exchange(""), []map[string]string{exchange("X25519MLKEM768")}, "unassessed", "", "", "", ""},
		"soonest has no component":      {ecdsa("P-384"), []map[string]string{noPrimitive}, "vulnerable", "approved", "exact", "", scope},
		"one curve spelled in two ways": {ecdsa("P-256"), []map[string]string{ecdsa("secp256r1")}, "vulnerable", "deprecated", "exact", "", ""},
	} {
		for _, oneSite := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/one site %t", name, oneSite), func(t *testing.T) {
				t.Parallel()
				findings := []entities.Finding{groupedFinding(0, tc.shown, oneSite)}
				for i, other := range tc.others {
					findings = append(findings, groupedFinding(i+1, other, oneSite))
				}
				alone, _ := onlyComponent(t, findings[0])
				want := ""
				for _, order := range orders(findings) {
					got, text := onlyComponent(t, order...)
					if want == "" {
						want = text
					}
					if text != want {
						t.Fatalf("the order of the findings changes the component:\n%s\nand\n%s", want, text)
					}
					p := propertyValues(&got)
					if p["scanoss:pqcStatus"] != tc.status || p["scanoss:pqcNISTStatus"] != tc.nist || p["scanoss:pqcNISTBasis"] != tc.basis ||
						p["scanoss:pqcNISTMissing"] != tc.missing || p["scanoss:pqcDateScope"] != tc.inScope {
						t.Errorf("properties = %v", p)
					}
					assertSameFacts(t, &got, &alone)
				}
			})
		}
	}
}

// assertSameFacts compares what a component states about its algorithm, all
// but the values a group collects from every finding.
func assertSameFacts(t *testing.T, got, want *cdx.Component) {
	t.Helper()
	facts := func(c *cdx.Component) string {
		crypto := *c.CryptoProperties
		algorithm := *crypto.AlgorithmProperties
		algorithm.CryptoFunctions = nil
		crypto.AlgorithmProperties = &algorithm
		properties := propertyValues(c)
		for name := range properties {
			if name == "scanoss:cryptoFunction" || name == "scanoss:pqcDateScope" || strings.HasPrefix(name, "scanoss:classical") {
				delete(properties, name)
			}
		}
		data, err := json.Marshal([]any{c.Name, crypto, properties})
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	if facts(got) != facts(want) {
		t.Errorf("the component states\n%s\nand its finding alone\n%s", facts(got), facts(want))
	}
}

// Findings with one parameter and the same dates are written as they always
// were: in report order, with nothing about the group.
func TestGroupWithOneParameterKeepsReportOrder(t *testing.T) {
	first := fields("algorithmName", "ECDSA", "algorithmFamily", "ECDSA", "ellipticCurve", "P-256", "operation", "verify", "algorithmMode", "z")
	second := fields("algorithmName", "ECDSA", "algorithmFamily", "ECDSA", "ellipticCurve", "P-256", "operation", "sign", "algorithmMode", "a")
	got, _ := onlyComponent(t, groupedFinding(1, first, false), groupedFinding(0, second, false))
	p := propertyValues(&got)
	if p["scanoss:cryptoFunction"] != "verify,sign" || p["scanoss:algorithmMode"] != "z" {
		t.Errorf("the component does not start from the first finding: %v", p)
	}
	if scope, ok := p["scanoss:pqcDateScope"]; ok {
		t.Errorf("pqcDateScope = %q on findings with the same dates", scope)
	}
}
