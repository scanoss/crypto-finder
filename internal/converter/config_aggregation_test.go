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
	"testing"

	cdx "github.com/CycloneDX/cyclonedx-go"

	"github.com/scanoss/crypto-finder/internal/entities"
)

// componentsOf converts findings read from files and returns the names of the
// components of one asset type.
func componentsOf(t *testing.T, assetType cdx.CryptoAssetType, findings ...entities.Finding) []string {
	t.Helper()
	bom, err := NewConverter().Convert(preparedReport(t, &entities.InterimReport{Tool: entities.ToolInfo{Name: "test", Version: "1.0"}, Findings: findings}))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, c := range *bom.Components {
		if c.CryptoProperties.AssetType == assetType {
			names = append(names, c.Name)
		}
	}
	return names
}

func fileAsset(file, block, rule string, md map[string]string) entities.Finding {
	return entities.Finding{FilePath: file, Language: "config", CryptographicAssets: []entities.CryptographicAsset{{
		StartLine: 1, EndLine: 1, Match: "-----BEGIN-----", Status: "pending", Origin: entities.OriginConfig,
		ConfigEntry: &entities.ConfigEntry{Format: "pem", Block: block, Path: []string{"x"}},
		Rules:       []entities.RuleInfo{{ID: rule}}, Metadata: md,
	}}}
}

// A certificate is one component wherever it is copied, and two certificates
// that share a subject stay two.
func TestFileCertificatesGroupByFingerprint(t *testing.T) {
	cert := func(file, fp string) entities.Finding {
		return fileAsset(file, "0", "config.x509.certificate", map[string]string{
			"assetType": "certificate", "certificateFormat": "X.509",
			"subject": "CN=svc", "fingerprintSHA256": fp,
		})
	}
	if got := componentsOf(t, cdx.CryptoAssetTypeCertificate, cert("a.crt", certFP), cert("b/a.crt", certFP)); len(got) != 1 {
		t.Errorf("one certificate in two files: %d components", len(got))
	}
	if got := componentsOf(t, cdx.CryptoAssetTypeCertificate, cert("a.crt", certFP), cert("b.crt", keyFP)); len(got) != 2 {
		t.Errorf("two certificates with one subject: %d components", len(got))
	}
}

// A key is one component wherever it is copied.
func TestFileKeysGroupByFingerprint(t *testing.T) {
	key := func(file string) entities.Finding {
		return fileAsset(file, "0", "config.key.private-key", map[string]string{
			"assetType":    "related-crypto-material",
			"materialType": "private-key", "materialAlgorithm": "RSA", "materialSize": "2048", "publicKeyFingerprintSHA256": keyFP,
		})
	}
	if got := componentsOf(t, cdx.CryptoAssetTypeRelatedCryptoMaterial, key("a.key"), key("b.key")); len(got) != 1 {
		t.Errorf("one key in two files: %d components", len(got))
	}
}

// Keys without a fingerprint, such as encrypted ones, are not merged across files.
func TestFileKeysWithoutFingerprintStayApart(t *testing.T) {
	key := func(file string) entities.Finding {
		return fileAsset(file, "0", "config.key.private-key", map[string]string{
			"assetType":    "related-crypto-material",
			"materialType": "private-key", "encrypted": "true",
		})
	}
	if got := componentsOf(t, cdx.CryptoAssetTypeRelatedCryptoMaterial, key("a.key"), key("b.key")); len(got) != 2 {
		t.Errorf("two encrypted keys: %d components", len(got))
	}
	inOne := fileAsset("both.pem", "0", "config.key.private-key", key("x").CryptographicAssets[0].Metadata)
	second := fileAsset("both.pem", "1", "config.key.private-key", key("x").CryptographicAssets[0].Metadata)
	inOne.CryptographicAssets = append(inOne.CryptographicAssets, second.CryptographicAssets...)
	if got := componentsOf(t, cdx.CryptoAssetTypeRelatedCryptoMaterial, inOne); len(got) != 2 {
		t.Errorf("two encrypted keys in one file: %d components", len(got))
	}
}
