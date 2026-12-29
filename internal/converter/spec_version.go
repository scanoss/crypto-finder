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
	"fmt"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/rs/zerolog/log"
)

// EncodeJSONVersion encodes a BOM built by Convert in an earlier CycloneDX
// version, validated against that version's official schema. cyclonedx-go
// does the downgrade; crypto values the version has no field for go to
// scanoss properties, as 1.7 does for values its schema lacks, and are
// counted in a warning.
func EncodeJSONVersion(bom *cdx.BOM, version cdx.SpecVersion, indent string) ([]byte, error) {
	if bom == nil {
		return nil, fmt.Errorf("BOM cannot be nil")
	}
	var buf bytes.Buffer
	if err := cdx.NewBOMEncoder(&buf, cdx.BOMFileFormatJSON).EncodeVersion(bom, version); err != nil {
		return nil, fmt.Errorf("encode CycloneDX %s: %w", version, err)
	}
	var downgraded cdx.BOM
	if err := cdx.NewBOMDecoder(&buf, cdx.BOMFileFormatJSON).Decode(&downgraded); err != nil {
		return nil, fmt.Errorf("decode CycloneDX %s: %w", version, err)
	}
	var kept keptFields
	if err := restoreComponents(bom.Components, downgraded.Components, &kept); err != nil {
		return nil, err
	}

	buf.Reset()
	encoder := cdx.NewBOMEncoder(&buf, cdx.BOMFileFormatJSON)
	encoder.SetPretty(indent != "")
	if err := encoder.Encode(&downgraded); err != nil {
		return nil, fmt.Errorf("encode CycloneDX %s: %w", version, err)
	}
	data := bytes.TrimRight(buf.Bytes(), "\n")
	if err := NewValidator().ValidateJSONVersion(data, version); err != nil {
		return nil, err
	}
	kept.warn(version)
	return data, nil
}

// restoreComponents pairs each component with its downgraded copy, puts
// cryptographic-asset back on it and keeps the crypto values the downgrade
// dropped. The type is lost because cyclonedx-go v0.12.0 rewrites it to
// application on 1.6, which defines it (CycloneDX/cyclonedx-go#298).
// TODO: drop the type restore once a cyclonedx-go release keeps the type on 1.6.
func restoreComponents(before, after *[]cdx.Component, kept *keptFields) error {
	b, a := componentList(before), componentList(after)
	// Components are matched by position; a list the downgrade changed would pair the wrong ones.
	if len(b) != len(a) {
		return fmt.Errorf("CycloneDX downgrade changed the component list (%d components, %d after); cannot restore cryptographic-asset types", len(b), len(a))
	}
	for i := range b {
		if b[i].Type == cdx.ComponentTypeCryptographicAsset {
			a[i].Type = cdx.ComponentTypeCryptographicAsset
		}
		kept.keep(&b[i], &a[i])
		if err := restoreComponents(b[i].Components, a[i].Components, kept); err != nil {
			return err
		}
	}
	return nil
}

func componentList(components *[]cdx.Component) []cdx.Component {
	if components == nil {
		return nil
	}
	return *components
}

// keptFields counts the crypto values the downgrade dropped and that were
// written to scanoss properties instead.
type keptFields struct{ family, primitive, protocolType, fingerprint int }

// keep writes each crypto value before has and after lost to the scanoss
// property 1.7 uses for a value its schema lacks.
func (k *keptFields) keep(before, after *cdx.Component) {
	b, a := before.CryptoProperties, after.CryptoProperties
	if b == nil || a == nil {
		return
	}
	if bp, ap := b.AlgorithmProperties, a.AlgorithmProperties; bp != nil && ap != nil {
		if bp.AlgorithmFamily != "" && ap.AlgorithmFamily == "" {
			addCustomProperty(after, scanossAlgorithmFamilyPropertyName, bp.AlgorithmFamily)
			k.family++
		}
		if bp.Primitive != "" && ap.Primitive == "" {
			ap.Primitive = cdx.CryptoPrimitiveOther
			addCustomProperty(after, primitiveField.property, string(bp.Primitive))
			k.primitive++
		}
	}
	if bp, ap := b.ProtocolProperties, a.ProtocolProperties; bp != nil && ap != nil && bp.Type != "" && ap.Type == "" {
		addCustomProperty(after, scanossProtocolTypePropertyName, string(bp.Type))
		k.protocolType++
	}
	k.fingerprint += keepFingerprints(b, a, after)
}

// keepFingerprints writes the certificate and key fingerprints the downgrade
// dropped to scanoss properties and returns how many.
func keepFingerprints(b, a *cdx.CryptoProperties, after *cdx.Component) int {
	n := 0
	if bp, ap := b.CertificateProperties, a.CertificateProperties; bp != nil && lostHash(bp.Fingerprint, ap == nil || ap.Fingerprint == nil) {
		addCustomProperty(after, scanossCertificateFingerprintPropertyName, bp.Fingerprint.Value)
		n++
	}
	if bp, ap := b.RelatedCryptoMaterialProperties, a.RelatedCryptoMaterialProperties; bp != nil && lostHash(bp.Fingerprint, ap == nil || ap.Fingerprint == nil) {
		addCustomProperty(after, scanossPublicKeyFingerprintPropertyName, bp.Fingerprint.Value)
		n++
	}
	return n
}

func lostHash(h *cdx.Hash, lost bool) bool {
	return lost && h != nil && h.Value != ""
}

func (k keptFields) warn(version cdx.SpecVersion) {
	if k.family+k.primitive+k.protocolType+k.fingerprint == 0 {
		return
	}
	log.Warn().
		Str("spec_version", version.String()).
		Int("algorithm_family", k.family).
		Int("algorithm_primitive", k.primitive).
		Int("protocol_type", k.protocolType).
		Int("fingerprint", k.fingerprint).
		Msg("CycloneDX " + version.String() + " has no field or value for some data in this CBOM; those values were written to scanoss properties")
}
