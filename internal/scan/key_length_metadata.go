// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: GPL-2.0-only

package scan

import (
	"maps"
	"strconv"
	"strings"

	"github.com/scanoss/crypto-finder/internal/engine"
	"github.com/scanoss/crypto-finder/internal/entities"
)

const (
	metadataKeyLength      = "keyLength"
	metadataMaterialSize   = "materialSize"
	metadataPublicKeySize  = "publicKeySize"
	metadataPrivateKeySize = "privateKeySize"
	assetTypeAlgorithm     = "algorithm"
)

// keyMaterialTypes are the related-crypto-material types whose size is the
// key size: a key a generator sized by `initialize(2048)` creates has 2048
// bits. A salt, nonce or iv is not sized by a key-size setter.
var keyMaterialTypes = map[string]bool{"key": true, "private-key": true, "public-key": true, "secret-key": true}

// MaterializeResolvedKeyLength writes the key size the call graph resolves
// for a finding into its metadata, so the size a rule cannot see
// (`kpg.initialize(2048)` on the generator a
// `KeyPairGenerator.getInstance("RSA")` finding returns, or a size passed
// through a constant) reaches the classification and the report. An
// algorithm takes it as keyLength; a key, as materialSize.
//
// The size is the resolved_key_length the call-graph export gives the
// finding's supporting calls, derived the same way (contract keySize roles
// over the finding's object lifecycle). It is written only when every
// supporting call that sets a key size resolves to one constant and they all
// agree: an unresolved setter, or two different sizes, leaves the finding as
// it was. A finding whose rule already states a size keeps it.
//
// result supplies the call graph and its ecosystem; report holds the findings
// it updates. It returns the number of assets given a size.
func MaterializeResolvedKeyLength(report *entities.InterimReport, result *engine.DepScanResult) int {
	if report == nil || result == nil || result.CallGraph == nil {
		return 0
	}
	var ctx *exportBuildContext
	written := 0
	for i := range report.Findings {
		finding := &report.Findings[i]
		for j := range finding.CryptographicAssets {
			asset := &finding.CryptographicAssets[j]
			field := keySizeField(asset)
			if field == "" {
				continue
			}
			if ctx == nil {
				scoped := *result
				scoped.Report = report
				ctx = newExportBuildContextWithFindings(&scoped, nil, 0)
				if ctx.kb == nil {
					return 0
				}
			}
			bits, ok := agreedSupportingKeyBits(deriveRawSupportingCallsForFinding(ctx, *finding, *asset))
			if !ok {
				continue
			}
			// Assets copied from one another may share a metadata map.
			metadata := maps.Clone(asset.Metadata)
			metadata[field] = strconv.Itoa(bits)
			asset.Metadata = metadata
			written++
		}
	}
	return written
}

// keySizeField names the metadata field a resolved key size goes to: keyLength
// for an algorithm, materialSize for a key. It is empty for any other asset,
// and for one whose metadata already states a size.
func keySizeField(asset *entities.CryptographicAsset) string {
	for _, key := range []string{metadataKeyLength, metadataMaterialSize, metadataPublicKeySize, metadataPrivateKeySize} {
		if strings.TrimSpace(asset.Metadata[key]) != "" {
			return ""
		}
	}
	switch asset.Metadata[metadataAssetType] {
	case assetTypeAlgorithm:
		return metadataKeyLength
	case assetTypeRelatedMaterial:
		if keyMaterialTypes[asset.Metadata[metadataMaterialType]] {
			return metadataMaterialSize
		}
	}
	return ""
}

// agreedSupportingKeyBits returns the one key size the supporting calls
// resolve. It reports false when none resolves a size, when any key-size
// setter is unresolved, or when two resolve different sizes.
func agreedSupportingKeyBits(calls []callGraphSupportingCall) (int, bool) {
	bits := 0
	for i := range calls {
		evidence := supportingCallKeyLength(&calls[i])
		if evidence == nil {
			continue
		}
		if evidence.Provenance != keyLengthProvenanceConstant || evidence.Bits == nil || *evidence.Bits <= 0 {
			return 0, false
		}
		if bits != 0 && bits != *evidence.Bits {
			return 0, false
		}
		bits = *evidence.Bits
	}
	return bits, bits > 0
}
