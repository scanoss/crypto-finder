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
// does the downgrade; fields the version lacks are dropped and counted in a
// warning.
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
	if err := restoreComponentTypes(bom.Components, downgraded.Components); err != nil {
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
	warnDroppedFields(bom, &downgraded, version)
	return data, nil
}

// restoreComponentTypes puts cryptographic-asset back on the components the
// downgrade turned into application: 1.6 defines the type, but cyclonedx-go
// v0.12.0 rewrites it (CycloneDX/cyclonedx-go#298).
// TODO: remove once a cyclonedx-go release keeps the type on 1.6.
func restoreComponentTypes(before, after *[]cdx.Component) error {
	b, a := componentList(before), componentList(after)
	// Types are matched by position; a list the downgrade changed would pair the wrong components.
	if len(b) != len(a) {
		return fmt.Errorf("CycloneDX downgrade changed the component list (%d components, %d after); cannot restore cryptographic-asset types", len(b), len(a))
	}
	for i := range b {
		if b[i].Type == cdx.ComponentTypeCryptographicAsset {
			a[i].Type = cdx.ComponentTypeCryptographicAsset
		}
		if err := restoreComponentTypes(b[i].Components, a[i].Components); err != nil {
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

// droppedFields counts the crypto fields set before the downgrade and empty
// after it.
type droppedFields struct{ family, primitive, protocolType int }

func (d *droppedFields) add(before, after *cdx.CryptoProperties) {
	if before == nil || after == nil {
		return
	}
	if b, a := before.AlgorithmProperties, after.AlgorithmProperties; b != nil && a != nil {
		d.family += lost(b.AlgorithmFamily, a.AlgorithmFamily)
		d.primitive += lost(string(b.Primitive), string(a.Primitive))
	}
	if b, a := before.ProtocolProperties, after.ProtocolProperties; b != nil && a != nil {
		d.protocolType += lost(string(b.Type), string(a.Type))
	}
}

func lost(before, after string) int {
	if before != "" && after == "" {
		return 1
	}
	return 0
}

// warnDroppedFields compares the crypto fields of each component before and
// after the downgrade; components keep their order.
func warnDroppedFields(before, after *cdx.BOM, version cdx.SpecVersion) {
	if before.Components == nil || after.Components == nil || len(*before.Components) != len(*after.Components) {
		return
	}
	var d droppedFields
	for i := range *before.Components {
		d.add((*before.Components)[i].CryptoProperties, (*after.Components)[i].CryptoProperties)
	}
	if d.family+d.primitive+d.protocolType == 0 {
		return
	}
	log.Warn().
		Str("spec_version", version.String()).
		Int("algorithm_family", d.family).
		Int("algorithm_primitive", d.primitive).
		Int("protocol_type", d.protocolType).
		Msg("CycloneDX " + version.String() + " has no field or value for some data in this CBOM; those fields were left out")
}
