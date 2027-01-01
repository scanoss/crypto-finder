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

// Package converter transforms crypto-finder interim format to CycloneDX CBOM format.
package converter

import (
	"sort"
	"strings"

	"github.com/scanoss/crypto-finder/internal/entities"
	"github.com/scanoss/crypto-finder/internal/oid"
	"github.com/scanoss/crypto-finder/internal/pqc"
)

// AggregatedAsset represents a cryptographic asset with all its occurrences and detection methods.
type AggregatedAsset struct {
	// Name is the CycloneDX component name (e.g., "CSPRNG", "SHA-256", "AES-256-GCM")
	Name string

	// AssetType is the type of cryptographic asset ("algorithm", "related-crypto-material", etc.)
	AssetType string

	// Occurrences tracks all locations where this asset was detected
	Occurrences []AssetOccurrence

	// Identities tracks all unique detection methods (rules) that found this asset
	Identities []AssetIdentity

	// CryptoFunctions collects the distinct raw cryptoFunction/operation values
	// (e.g. "encrypt", "decrypt") seen across every asset grouped into this
	// entry, in first-seen order. Two rules can legitimately share one algorithm
	// identity while detecting different operations at the same declaration
	// site (e.g. AESEngine.init synthesized once as encrypt and once as
	// decrypt) -- this field preserves both instead of only the
	// ReferenceAsset's single value.
	CryptoFunctions []string

	// ReferenceAsset holds one representative asset for extracting common metadata
	ReferenceAsset *entities.CryptographicAsset

	// Classical is the most severe classical security assessment among the
	// grouped assets. It can differ within one group: the key size that
	// decides an RSA status is not part of the aggregation key, so a 1024-bit
	// use must not hide behind a 3072-bit one.
	Classical *entities.ClassicalAssessment

	// PQC is the post-quantum classification with the soonest NIST dates among
	// the grouped assets, and soonest the assets that have it. PQCMixed is set
	// when another asset has a different one; PQCParameter is then the curve or
	// key size that gives these dates, if one does. Like the key size above,
	// the curve is not part of the aggregation key, so a P-256 use must not
	// hide behind a P-384 one. A group without a vulnerable asset has no dates:
	// PQC is then that of ReferenceAsset and PQCMixed is not set.
	PQC          *entities.PQCClassification
	PQCMixed     bool
	PQCParameter string
	soonest      []*entities.CryptographicAsset

	// ReferenceFinding holds one representative finding for context
	ReferenceFinding *entities.Finding
}

// AssetOccurrence represents a single detection instance of a cryptographic asset.
type AssetOccurrence struct {
	// FilePath is the location of the file containing the asset
	FilePath string

	// StartLine is the line number where the asset was detected
	StartLine int

	// EndLine is the line number where the asset ends
	EndLine int

	// RuleIDs contains all rule IDs that detected this occurrence
	// Multiple rules can detect the same cryptographic asset
	RuleIDs []string

	// API is the cryptographic API that was detected (if available)
	API string

	// Match is the code snippet that was matched
	Match string
	// Dependency attributes the occurrence to the dependency it was found in;
	// nil for the project's own code.
	Dependency *entities.DependencyInfo
}

// AssetIdentity represents a unique detection method for a cryptographic asset.
type AssetIdentity struct {
	// RuleID is the unique identifier of the detection rule
	RuleID string

	// API is the cryptographic API detected by this rule (if available)
	API string

	// Message is the human-readable description from the rule
	Message string

	// Match is the code snippet that was matched
	Match string

	// Severity is the severity level of the finding
	Severity string

	// Confidence is the confidence level of this detection (0.0 to 1.0)
	Confidence float64

	// FromFile marks a rule that read a configuration file, certificate or
	// key rather than source code.
	FromFile bool
}

// Aggregator groups cryptographic assets by their identity.
type Aggregator struct {
	algorithmMapper     *AlgorithmMapper
	relatedCryptoMapper *RelatedCryptoMapper
}

// NewAggregator creates a new asset aggregator.
func NewAggregator() *Aggregator {
	return &Aggregator{
		algorithmMapper:     NewAlgorithmMapper(),
		relatedCryptoMapper: NewRelatedCryptoMapper(),
	}
}

// AggregateAssets groups cryptographic assets by their identity (CDX component name).
// Assets are grouped such that multiple occurrences of the same crypto asset
// (e.g., SHA-256 used in multiple files) are combined into a single aggregated entry.
func (a *Aggregator) AggregateAssets(report *entities.InterimReport) ([]AggregatedAsset, error) {
	return a.aggregateFindings(report.Findings)
}

// AggregateResolvedAssets reads an OID-resolved report without weakening it to
// the raw interim type.
func (a *Aggregator) AggregateResolvedAssets(report *oid.ResolvedReport) ([]AggregatedAsset, error) {
	return a.aggregateFindings(report.Findings)
}

func (a *Aggregator) aggregateFindings(findings []entities.Finding) ([]AggregatedAsset, error) {
	// Map to group assets by their unique key
	assetMap := make(map[string]*AggregatedAsset)
	var refresher pqc.Refresher

	// Iterate through all findings and assets
	for i := range findings {
		finding := &findings[i]

		for j := range finding.CryptographicAssets {
			asset := &finding.CryptographicAssets[j]

			// Get the asset type
			assetType, ok := asset.Metadata["assetType"]
			if !ok || assetType == "" {
				continue // Skip assets without type
			}

			// Generate the asset key (CDX component name) based on asset type
			assetName := a.getAssetKey(asset)
			assetKey := a.getAggregationKey(asset, finding.FilePath)

			classification := refresher.Current(asset)

			// Create or retrieve aggregated asset
			aggregated, exists := assetMap[assetKey]
			if !exists {
				aggregated = &AggregatedAsset{
					Name:             assetName,
					AssetType:        assetType,
					Occurrences:      []AssetOccurrence{},
					Identities:       []AssetIdentity{},
					ReferenceAsset:   asset,
					ReferenceFinding: finding,
					PQC:              classification,
				}
				assetMap[assetKey] = aggregated
			}

			// Add occurrence
			// Collect all rule IDs from the asset's rules
			ruleIDs := make([]string, len(asset.Rules))
			for i, rule := range asset.Rules {
				ruleIDs[i] = rule.ID
			}

			occurrence := AssetOccurrence{
				FilePath:   finding.FilePath,
				StartLine:  asset.StartLine,
				EndLine:    asset.EndLine,
				RuleIDs:    ruleIDs,
				API:        asset.Metadata["api"],
				Match:      asset.Match,
				Dependency: dependencyOf(asset),
			}
			aggregated.Occurrences = append(aggregated.Occurrences, occurrence)

			// Add identity if it's a new rule
			a.addIdentityIfNew(aggregated, asset)

			// Merge this asset's crypto function into the group (deduped).
			a.addCryptoFunctionIfNew(aggregated, asset)

			aggregated.addPQC(classification, asset)
			aggregated.Classical = pqc.WorseClassical(aggregated.Classical, refresher.CurrentClassical(asset))
		}
	}

	// Convert map to slice
	result := make([]AggregatedAsset, 0, len(assetMap))
	for _, aggregated := range assetMap {
		aggregated.finishPQC(&refresher)
		result = append(result, *aggregated)
	}

	return result, nil
}

// addPQC keeps the soonest classification of the group.
func (g *AggregatedAsset) addPQC(c *entities.PQCClassification, asset *entities.CryptographicAsset) {
	g.PQCMixed = g.PQCMixed || !pqc.Same(g.PQC, c)
	switch order := pqc.CompareSoonest(c, g.PQC); {
	case order < 0:
		g.PQC, g.soonest = c, []*entities.CryptographicAsset{asset}
	case order == 0:
		g.soonest = append(g.soonest, asset)
	}
}

// finishPQC completes the classification once the group has all its findings.
// Without a vulnerable one there is no date to compare, so the group keeps the
// classification of its first finding, as it does its other fields. Of several
// findings with the soonest dates, the parameter that sorts first is named, so
// that the order of the findings never decides.
func (g *AggregatedAsset) finishPQC(refresher *pqc.Refresher) {
	if !pqc.Dated(g.PQC) {
		g.PQC, g.PQCMixed = refresher.Current(g.ReferenceAsset), false
	}
	if !g.PQCMixed {
		return
	}
	for i, asset := range g.soonest {
		if parameter := refresher.DateParameter(asset, g.PQC); i == 0 || parameter < g.PQCParameter {
			g.PQCParameter = parameter
		}
	}
}

// getAggregationKey scopes serial-less certificate identities to their source
// file, and keeps related crypto material that differs only in size apart.
func (a *Aggregator) getAggregationKey(asset *entities.CryptographicAsset, filePath string) string {
	// A certificate or key read from a file is the same one wherever it is
	// copied, and another one when its fingerprint differs.
	switch {
	case asset.Metadata["assetType"] == AssetTypeCertificate && asset.Metadata["fingerprintSHA256"] != "":
		return "certificate:fingerprint:" + asset.Metadata["fingerprintSHA256"]
	case asset.Metadata["assetType"] == AssetTypeRelatedCryptoMaterial && asset.Metadata["publicKeyFingerprintSHA256"] != "":
		return "material:" + asset.Metadata["materialType"] + ":fingerprint:" + asset.Metadata["publicKeyFingerprintSHA256"]
	}
	if asset.Metadata["assetType"] == AssetTypeRelatedCryptoMaterial {
		if asset.Origin == entities.OriginConfig { // no fingerprint: told apart by where it sits
			block := ""
			if asset.ConfigEntry != nil {
				block = asset.ConfigEntry.Block
			}
			return filePath + "\x00" + block + "\x00" + materialIdentityOf(asset).key()
		}
		return materialIdentityOf(asset).key()
	}
	key := a.getAssetKey(asset)
	if asset.Metadata["assetType"] == AssetTypeCertificate && strings.TrimSpace(asset.Metadata["certificateSerialNumber"]) == "" {
		return filePath + "\x00" + key
	}
	return key
}

// getAssetKey generates the unique key for grouping assets.
// For algorithms, this is the CDX component name (e.g., "SHA-256", "AES-256-GCM").
// For related-crypto-material, this is the material's type, algorithm, size and curve.
func (a *Aggregator) getAssetKey(asset *entities.CryptographicAsset) string {
	assetType := asset.Metadata["assetType"]

	switch assetType {
	case AssetTypeAlgorithm:
		return a.algorithmMapper.getAlgorithmName(asset)
	case AssetTypeRelatedCryptoMaterial:
		return a.relatedCryptoMapper.getMaterialName(asset)
	case AssetTypeProtocol, AssetTypeCertificate:
		return asset.GetKey()
	default:
		// For other types, there is no supported aggregation key.
		return ""
	}
}

// addIdentityIfNew adds a new identity entry if this rule hasn't been seen for this asset.
func (a *Aggregator) addIdentityIfNew(aggregated *AggregatedAsset, asset *entities.CryptographicAsset) {
	api := asset.Metadata["api"]

	// Process each rule from the asset's rules
	for _, rule := range asset.Rules {
		ruleID := rule.ID

		// Check if we already have an identity for this rule + API combination
		found := false
		for _, existing := range aggregated.Identities {
			if existing.RuleID == ruleID && existing.API == api {
				found = true
				break
			}
		}

		if !found {
			// Add new identity
			identity := AssetIdentity{
				RuleID:     ruleID,
				API:        api,
				Message:    rule.Message,
				Severity:   rule.Severity,
				Match:      asset.Match,
				Confidence: 1.0, // Default confidence for source-code-analysis
				FromFile:   asset.Origin == entities.OriginConfig,
			}
			aggregated.Identities = append(aggregated.Identities, identity)
		}
	}
}

// addCryptoFunctionIfNew appends asset's raw cryptoFunction/operation value to
// aggregated.CryptoFunctions when it resolves to something non-empty and is
// not already present, preserving first-seen order.
func (a *Aggregator) addCryptoFunctionIfNew(aggregated *AggregatedAsset, asset *entities.CryptographicAsset) {
	raw := resolveRawCryptoFunction(asset)
	if raw == "" {
		return
	}
	for _, existing := range aggregated.CryptoFunctions {
		if existing == raw {
			return
		}
	}
	aggregated.CryptoFunctions = append(aggregated.CryptoFunctions, raw)
}

// SortAssets sorts aggregated assets alphabetically by Name for deterministic output.
func (a *Aggregator) SortAssets(assets []AggregatedAsset) {
	sort.Slice(assets, func(i, j int) bool {
		return assets[i].Name < assets[j].Name
	})
}

// dependencyOf returns the dependency an asset was found in, when it carries a
// package URL to name it by.
func dependencyOf(asset *entities.CryptographicAsset) *entities.DependencyInfo {
	if asset.DependencyInfo == nil || strings.TrimSpace(asset.DependencyInfo.PURL) == "" {
		return nil
	}
	return asset.DependencyInfo
}
