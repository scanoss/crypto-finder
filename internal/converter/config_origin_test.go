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
	"strings"
	"testing"

	cdx "github.com/CycloneDX/cyclonedx-go"

	"github.com/scanoss/crypto-finder/internal/entities"
)

const (
	certFP = "d6d64d5b859996258bdbcf8a9374136a37e9cc3124c2e2441738a299d521ebad"
	keyFP  = "801e20247980b7c7811503654b42654e13441fcdc20623519682dde4509aa0eb"
)

// fileOriginReport holds a certificate and a key read from files beside a
// certificate and an algorithm found in code.
func fileOriginReport() *entities.InterimReport {
	file := func(rule string, md map[string]string) entities.CryptographicAsset {
		return entities.CryptographicAsset{
			StartLine: 1, EndLine: 1, Match: "-----BEGIN CERTIFICATE-----", Status: "pending",
			Origin: entities.OriginConfig, Rules: []entities.RuleInfo{{ID: rule}}, Metadata: md,
		}
	}
	code := func(rule string, md map[string]string) entities.CryptographicAsset {
		return entities.CryptographicAsset{
			StartLine: 9, EndLine: 9, Match: "x509.ParseCertificate(der)", Status: "pending",
			Origin: entities.OriginCode, Rules: []entities.RuleInfo{{ID: rule}}, Metadata: md,
		}
	}
	return &entities.InterimReport{Tool: entities.ToolInfo{Name: "test", Version: "1.0"}, Findings: []entities.Finding{
		{FilePath: "certs/server.crt", Language: "config", CryptographicAssets: []entities.CryptographicAsset{
			file("config.x509.certificate", map[string]string{
				"assetType": "certificate", "certificateFormat": "X.509", "certificateType": "x509",
				"certificateSerialNumber": "2a", "subject": "CN=svc.example", "issuer": "CN=ca.example",
				"notValidBefore": "2026-01-01T00:00:00Z", "notValidAfter": "2027-01-01T00:00:00Z", "fingerprintSHA256": certFP,
			}),
		}},
		{FilePath: "certs/server.key", Language: "config", CryptographicAssets: []entities.CryptographicAsset{
			file("config.key.private-key", map[string]string{
				"assetType": "related-crypto-material", "materialType": "private-key",
				"materialAlgorithm": "RSA", "algorithmName": "RSA", "materialSize": "2048", "publicKeyFingerprintSHA256": keyFP,
			}),
		}},
		{FilePath: "main.go", Language: "go", CryptographicAssets: []entities.CryptographicAsset{
			code("go.crypto.x509.parse-certificate", map[string]string{"assetType": "certificate", "certificateFormat": "X.509", "library": "crypto/x509"}),
		}},
	}}
}

func TestFileFindingsInTheCBOM(t *testing.T) {
	bom, err := NewConverter().Convert(preparedReport(t, fileOriginReport()))
	if err != nil {
		t.Fatal(err)
	}
	var fileCert, codeCert, key *cdx.Component
	for i := range *bom.Components {
		c := &(*bom.Components)[i]
		switch {
		case c.CryptoProperties.AssetType == cdx.CryptoAssetTypeCertificate && c.Name == "CN=svc.example":
			fileCert = c
		case c.CryptoProperties.AssetType == cdx.CryptoAssetTypeCertificate:
			codeCert = c
		case c.CryptoProperties.AssetType == cdx.CryptoAssetTypeRelatedCryptoMaterial:
			key = c
		}
	}
	if fileCert == nil || codeCert == nil || key == nil {
		t.Fatalf("components: file certificate %v, code certificate %v, key %v", fileCert != nil, codeCert != nil, key != nil)
	}
	technique := func(c *cdx.Component) cdx.EvidenceIdentityTechnique {
		return (*(*c.Evidence.Identity.Identities)[0].Methods)[0].Technique
	}

	// A file is read, not code: CycloneDX has no technique for it but other.
	if technique(fileCert) != cdx.EvidenceIdentityTechniqueOther || technique(key) != cdx.EvidenceIdentityTechniqueOther {
		t.Errorf("file techniques %q %q, want other", technique(fileCert), technique(key))
	}
	got := *fileCert.CryptoProperties.CertificateProperties
	want := cdx.CertificateProperties{
		SerialNumber: "2a", SubjectName: "CN=svc.example", IssuerName: "CN=ca.example",
		NotValidBefore: "2026-01-01T00:00:00Z", NotValidAfter: "2027-01-01T00:00:00Z", CertificateFormat: "X.509",
		Fingerprint: &cdx.Hash{Algorithm: cdx.HashAlgoSHA256, Value: certFP},
	}
	if g, w := mustJSON(t, got), mustJSON(t, want); g != w {
		t.Errorf("file certificate\n got %s\nwant %s", g, w)
	}
	if fp := key.CryptoProperties.RelatedCryptoMaterialProperties.Fingerprint; fp == nil || fp.Value != keyFP {
		t.Errorf("key fingerprint %+v", fp)
	}

	// A certificate found in code keeps what it always had.
	if technique(codeCert) != cdx.EvidenceIdentityTechniqueSourceCodeAnalysis {
		t.Errorf("code technique %q", technique(codeCert))
	}
	if g := mustJSON(t, *codeCert.CryptoProperties.CertificateProperties); g != `{"certificateFormat":"X.509"}` {
		t.Errorf("code certificate %s", g)
	}

	// Both spec versions validate; 1.6 has no serialNumber or fingerprint.
	for _, v := range []cdx.SpecVersion{cdx.SpecVersion1_7, cdx.SpecVersion1_6} {
		data, err := EncodeJSONVersion(bom, v, "")
		if err != nil {
			t.Fatalf("encode %s: %v", v, err)
		}
		if err := NewValidator().ValidateJSONVersion(data, v); err != nil {
			t.Errorf("%s: %v", v, err)
		}
	}
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// CycloneDX 1.6 has no fingerprint field: the values stay as properties, so a
// key can still be tied to its certificate.
func TestFingerprintsKeptInCycloneDX16(t *testing.T) {
	bom, err := NewConverter().Convert(preparedReport(t, fileOriginReport()))
	if err != nil {
		t.Fatal(err)
	}
	data, err := EncodeJSONVersion(bom, cdx.SpecVersion1_6, "")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Components []struct {
			Name       string `json:"name"`
			Properties []struct{ Name, Value string }
		} `json:"components"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, c := range doc.Components {
		for _, p := range c.Properties {
			if strings.Contains(p.Name, "Fingerprint") {
				got[p.Name] = p.Value
			}
		}
	}
	want := map[string]string{"scanoss:certificateFingerprintSHA256": certFP, "scanoss:publicKeyFingerprintSHA256": keyFP}
	if len(got) != len(want) || got["scanoss:certificateFingerprintSHA256"] != certFP || got["scanoss:publicKeyFingerprintSHA256"] != keyFP {
		t.Errorf("1.6 fingerprint properties = %v, want %v", got, want)
	}
	if data17, err := EncodeJSONVersion(bom, cdx.SpecVersion1_7, ""); err != nil || strings.Contains(string(data17), "FingerprintSHA256") {
		t.Errorf("1.7 output carries a fingerprint property, or failed: %v", err)
	}
}

// A suite read from a file names its component; a code finding's raw suite
// expression stays out of cipherSuites.
func TestFileCipherSuiteInTheCBOM(t *testing.T) {
	suite := func(origin, file string) entities.Finding {
		return entities.Finding{FilePath: file, Language: "config", CryptographicAssets: []entities.CryptographicAsset{{
			StartLine: 1, EndLine: 1, Match: "ssl_ciphers", Status: "pending", Origin: origin,
			Rules:    []entities.RuleInfo{{ID: "config.nginx.ssl-ciphers.cipher-suite"}},
			Metadata: map[string]string{"assetType": "protocol", "protocolType": "tls", "protocolCipherSuites": "ECDHE-RSA-AES128-GCM-SHA256"},
		}}}
	}
	for origin, want := range map[string]string{entities.OriginConfig: "ECDHE-RSA-AES128-GCM-SHA256", entities.OriginCode: ""} {
		report := &entities.InterimReport{Tool: entities.ToolInfo{Name: "test", Version: "1.0"}, Findings: []entities.Finding{suite(origin, "f")}}
		bom, err := NewConverter().Convert(preparedReport(t, report))
		if err != nil {
			t.Fatal(err)
		}
		c := (*bom.Components)[0]
		got := ""
		if s := c.CryptoProperties.ProtocolProperties.CipherSuites; s != nil {
			got = (*s)[0].Name
		}
		if got != want || want != "" && c.Name != want {
			t.Errorf("%s: component %q, suite %q, want %q", origin, c.Name, got, want)
		}
	}
}

// What decided a classical status that is no family reaches the CBOM, valid
// in CycloneDX 1.7 and 1.6.
func TestClassicalDecidedByInTheCBOM(t *testing.T) {
	report := &entities.InterimReport{Tool: entities.ToolInfo{Name: "test", Version: "1.0"}, Findings: []entities.Finding{{
		FilePath: "nginx.conf", Language: "config", CryptographicAssets: []entities.CryptographicAsset{{
			StartLine: 1, EndLine: 1, Match: "ssl_ciphers", Status: "pending", Origin: entities.OriginConfig,
			Rules: []entities.RuleInfo{{ID: "config.nginx.ssl-ciphers.cipher-suite"}},
			Metadata: map[string]string{
				"assetType": "protocol", "protocolType": "tls", "algorithmName": "NULL-SHA", "protocolCipherSuites": "NULL-SHA",
			},
		}},
	}}}
	bom, err := NewConverter().Convert(preparedReport(t, report))
	if err != nil {
		t.Fatal(err)
	}
	c := (*bom.Components)[0]
	if got := propertyValues(&c)["scanoss:classicalDecidedBy"]; got != "null-cipher" {
		t.Errorf("scanoss:classicalDecidedBy = %q, want null-cipher", got)
	}
	for _, version := range []cdx.SpecVersion{cdx.SpecVersion1_7, cdx.SpecVersion1_6} {
		data, err := EncodeJSONVersion(bom, version, "")
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(data), `"scanoss:classicalDecidedBy"`) {
			t.Errorf("%v: property dropped", version)
		}
		if err := NewValidator().ValidateJSONVersion(data, version); err != nil {
			t.Errorf("%v: %v", version, err)
		}
	}
}
