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

	// ReferenceAsset is the asset whose metadata the component shows, and PQC
	// is its classification: both always come from the same finding.
	ReferenceAsset *entities.CryptographicAsset

	// Classical is the most severe classical security assessment among the
	// grouped assets. It can differ within one group: the key size that
	// decides an RSA status is not part of the aggregation key, so a 1024-bit
	// use must not hide behind a 3072-bit one.
	Classical *entities.ClassicalAssessment

	// PQC is the classification with the soonest NIST dates among the grouped
	// assets. Like the key size above, the curve is not part of the aggregation
	// key, so a P-256 use must not hide behind a P-384 one.
	PQC *entities.PQCClassification

	// PQCVaries is set when the grouped assets have different dates, curves or
	// key sizes, so that PQC does not apply to each of them.
	PQCVaries bool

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
	groups := make(map[string][]groupedAsset)
	var refresher pqc.Refresher

	for i := range findings {
		finding := &findings[i]
		for j := range finding.CryptographicAssets {
			asset := &finding.CryptographicAssets[j]
			if asset.Metadata["assetType"] == "" {
				continue // Skip assets without type
			}
			key := a.getAggregationKey(asset, finding.FilePath)
			groups[key] = append(groups[key], groupedAsset{finding: finding, asset: asset, pqc: refresher.Current(asset)})
		}
	}

	result := make([]AggregatedAsset, 0, len(groups))
	for _, group := range groups {
		mixed := a.orderMixedGroup(group)
		aggregated := a.aggregateGroup(group, &refresher)
		aggregated.PQCVaries = mixed && datesVary(group)
		result = append(result, aggregated)
	}
	return result, nil
}

// aggregateGroup describes a group by its first asset and collects what the
// others add.
func (a *Aggregator) aggregateGroup(group []groupedAsset, refresher *pqc.Refresher) AggregatedAsset {
	first := group[0]
	aggregated := AggregatedAsset{
		Name:             a.getAssetKey(first.asset),
		AssetType:        first.asset.Metadata["assetType"],
		Occurrences:      make([]AssetOccurrence, 0, len(group)),
		Identities:       []AssetIdentity{},
		ReferenceAsset:   first.asset,
		ReferenceFinding: first.finding,
		PQC:              first.pqc,
	}
	for _, member := range group {
		asset := member.asset
		ruleIDs := make([]string, len(asset.Rules))
		for i, rule := range asset.Rules {
			ruleIDs[i] = rule.ID
		}
		aggregated.Occurrences = append(aggregated.Occurrences, AssetOccurrence{
			FilePath:   member.finding.FilePath,
			StartLine:  asset.StartLine,
			EndLine:    asset.EndLine,
			RuleIDs:    ruleIDs,
			API:        asset.Metadata["api"],
			Match:      asset.Match,
			Dependency: dependencyOf(asset),
		})
		a.addIdentityIfNew(&aggregated, asset)
		a.addCryptoFunctionIfNew(&aggregated, asset)
		aggregated.Classical = pqc.WorseClassical(aggregated.Classical, refresher.CurrentClassical(asset))
	}
	return aggregated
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
