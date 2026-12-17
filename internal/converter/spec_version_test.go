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
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
)

// bomWith17OnlyData holds one value of each kind CycloneDX 1.6 lacks, and
// one it keeps.
func bomWith17OnlyData() *cdx.BOM {
	components := []cdx.Component{
		{
			Type: cdx.ComponentTypeCryptographicAsset, BOMRef: "crypto/algorithm/aes-256-gcm@aaa", Name: "AES-256-GCM",
			CryptoProperties: &cdx.CryptoProperties{
				AssetType: cdx.CryptoAssetTypeAlgorithm,
				AlgorithmProperties: &cdx.CryptoAlgorithmProperties{
					Primitive: cdx.CryptoPrimitiveAE, AlgorithmFamily: "AES", ParameterSetIdentifier: "256",
					Mode: cdx.CryptoAlgorithmModeGCM, Padding: cdx.CryptoPaddingPKCS7,
				},
				OID: "2.16.840.1.101.3.4.1.46",
			},
		},
		{
			Type: cdx.ComponentTypeCryptographicAsset, BOMRef: "crypto/algorithm/aes-key-wrap@bbb", Name: "AES-KW",
			CryptoProperties: &cdx.CryptoProperties{
				AssetType:           cdx.CryptoAssetTypeAlgorithm,
				AlgorithmProperties: &cdx.CryptoAlgorithmProperties{Primitive: cdx.CryptoPrimitiveKeyWrap, AlgorithmFamily: "AES"},
			},
		},
		{
			Type: cdx.ComponentTypeCryptographicAsset, BOMRef: "crypto/protocol/dtls@ccc", Name: "DTLS",
			CryptoProperties: &cdx.CryptoProperties{
				AssetType:          cdx.CryptoAssetTypeProtocol,
				ProtocolProperties: &cdx.CryptoProtocolProperties{Type: cdx.CryptoProtocolTypeDTLS, Version: "1.2"},
			},
		},
	}
	return &cdx.BOM{
		BOMFormat: "CycloneDX", SpecVersion: cdx.SpecVersion1_7, Version: 1,
		SerialNumber: "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79",
		Components:   &components,
	}
}

func TestEncodeJSONVersionWritesValidCycloneDX16(t *testing.T) {
	var logs bytes.Buffer
	previous := log.Logger
	log.Logger = zerolog.New(&logs)
	t.Cleanup(func() { log.Logger = previous })

	bom := bomWith17OnlyData()
	data, err := EncodeJSONVersion(bom, cdx.SpecVersion1_6, "  ")
	if err != nil {
		t.Fatalf("EncodeJSONVersion: %v", err)
	}
	if err := NewValidator().ValidateJSONVersion(data, cdx.SpecVersion1_6); err != nil {
		t.Fatalf("output is not valid 1.6: %v", err)
	}

	var got struct {
		Schema      string `json:"$schema"`
		SpecVersion string `json:"specVersion"`
		Components  []struct {
			Type       string `json:"type"`
			Name       string `json:"name"`
			Properties []struct {
				Name  string `json:"name"`
				Value string `json:"value"`
			} `json:"properties"`
			CryptoProperties struct {
				OID                 string         `json:"oid"`
				AlgorithmProperties map[string]any `json:"algorithmProperties"`
				ProtocolProperties  map[string]any `json:"protocolProperties"`
			} `json:"cryptoProperties"`
		} `json:"components"`
	}
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	if got.SpecVersion != "1.6" || got.Schema != "http://cyclonedx.org/schema/bom-1.6.schema.json" {
		t.Errorf("specVersion %q, $schema %q", got.SpecVersion, got.Schema)
	}
	for _, c := range got.Components {
		if c.Type != "cryptographic-asset" {
			t.Errorf("%s has type %q, want cryptographic-asset", c.Name, c.Type)
		}
	}
	properties := func(i int) map[string]string {
		named := map[string]string{}
		for _, p := range got.Components[i].Properties {
			named[p.Name] = p.Value
		}
		return named
	}
	for i, want := range []map[string]string{
		{"scanoss:algorithmFamily": "AES"},
		{"scanoss:algorithmFamily": "AES", "scanoss:algorithmPrimitive": "key-wrap"},
		{"scanoss:protocolType": "dtls"},
	} {
		if named := properties(i); fmt.Sprint(named) != fmt.Sprint(want) {
			t.Errorf("%s properties = %v, want %v", got.Components[i].Name, named, want)
		}
	}
	aes, kw, dtls := got.Components[0].CryptoProperties, got.Components[1].CryptoProperties, got.Components[2].CryptoProperties
	if _, ok := aes.AlgorithmProperties["algorithmFamily"]; ok {
		t.Error("algorithmFamily kept; 1.6 has no such field")
	}
	for field, want := range map[string]any{"primitive": "ae", "parameterSetIdentifier": "256", "mode": "gcm", "padding": "pkcs7"} {
		if aes.AlgorithmProperties[field] != want {
			t.Errorf("AES %s = %v, want %v", field, aes.AlgorithmProperties[field], want)
		}
	}
	if aes.OID != "2.16.840.1.101.3.4.1.46" {
		t.Errorf("AES oid = %q", aes.OID)
	}
	if kw.AlgorithmProperties["primitive"] != "other" {
		t.Errorf("AES-KW primitive = %v, want other", kw.AlgorithmProperties["primitive"])
	}
	if _, ok := dtls.ProtocolProperties["type"]; ok || dtls.ProtocolProperties["version"] != "1.2" {
		t.Errorf("DTLS protocolProperties = %v, want version only", dtls.ProtocolProperties)
	}

	if bom.SpecVersion != cdx.SpecVersion1_7 || (*bom.Components)[0].CryptoProperties.AlgorithmProperties.AlgorithmFamily != "AES" || (*bom.Components)[0].Properties != nil {
		t.Error("the BOM passed in was changed")
	}
	for _, want := range []string{`"algorithm_family":2`, `"algorithm_primitive":1`, `"protocol_type":1`} {
		if !strings.Contains(logs.String(), want) {
			t.Errorf("warning %q missing from %s", want, logs.String())
		}
	}
}

func TestValidateJSONVersionUsesThatVersionsSchema(t *testing.T) {
	data, err := json.Marshal(bomWith17OnlyData())
	if err != nil {
		t.Fatal(err)
	}
	if err := NewValidator().ValidateJSONVersion(data, cdx.SpecVersion1_7); err != nil {
		t.Fatalf("1.7 document rejected by the 1.7 schema: %v", err)
	}
	as16 := bytes.Replace(data, []byte(`"specVersion":"1.7"`), []byte(`"specVersion":"1.6"`), 1)
	err = NewValidator().ValidateJSONVersion(as16, cdx.SpecVersion1_6)
	if err == nil || !strings.Contains(err.Error(), "official CycloneDX 1.6 schema rejected BOM") || !strings.Contains(err.Error(), "algorithmFamily") {
		t.Fatalf("1.7-only fields passed the 1.6 schema: %v", err)
	}
}

func TestEncodeJSONVersionRestoresNestedCryptoAssetTypes(t *testing.T) {
	nested := []cdx.Component{{
		Type: cdx.ComponentTypeCryptographicAsset, BOMRef: "crypto/algorithm/aes@nested", Name: "AES",
		CryptoProperties: &cdx.CryptoProperties{
			AssetType:           cdx.CryptoAssetTypeAlgorithm,
			AlgorithmProperties: &cdx.CryptoAlgorithmProperties{Primitive: cdx.CryptoPrimitiveBlockCipher},
		},
	}}
	library := []cdx.Component{{Type: cdx.ComponentTypeLibrary, BOMRef: "pkg:npm/lib@1.0.0", Name: "lib", Components: &nested}}
	bom := &cdx.BOM{
		BOMFormat: "CycloneDX", SpecVersion: cdx.SpecVersion1_7, Version: 1,
		SerialNumber: "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79",
		Components:   &library,
	}
	data, err := EncodeJSONVersion(bom, cdx.SpecVersion1_6, "")
	if err != nil {
		t.Fatalf("EncodeJSONVersion: %v", err)
	}
	var got struct {
		Components []struct {
			Type       string `json:"type"`
			Components []struct {
				Type string `json:"type"`
			} `json:"components"`
		} `json:"components"`
	}
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Components) != 1 || got.Components[0].Type != "library" ||
		len(got.Components[0].Components) != 1 || got.Components[0].Components[0].Type != "cryptographic-asset" {
		t.Errorf("1.6 components %+v, want a library holding a cryptographic-asset", got.Components)
	}
}

func TestRestoreComponentsRefusesAChangedComponentList(t *testing.T) {
	before := []cdx.Component{
		{Type: cdx.ComponentTypeCryptographicAsset, Name: "AES"},
		{Type: cdx.ComponentTypeCryptographicAsset, Name: "RSA"},
	}
	after := []cdx.Component{{Type: cdx.ComponentTypeApplication, Name: "RSA"}}
	err := restoreComponents(&before, &after, &keptFields{})
	if err == nil || !strings.Contains(err.Error(), "cannot restore cryptographic-asset types") {
		t.Fatalf("restoreComponents = %v, want the changed-list error", err)
	}
	if after[0].Type != cdx.ComponentTypeApplication {
		t.Error("types were restored on a list that no longer pairs by position")
	}
}
