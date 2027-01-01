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
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/google/uuid"
	"github.com/rs/zerolog/log"
	pqcdataset "github.com/scanoss/crypto-pqc-dataset"

	"github.com/scanoss/crypto-finder/internal/entities"
	"github.com/scanoss/crypto-finder/internal/oid"
	"github.com/scanoss/crypto-finder/internal/pqc"
)

// Asset type constants matching CycloneDX 1.7 cryptographic asset type enum.
const (
	// AssetTypeAlgorithm represents cryptographic algorithms (AES, RSA, SHA-256, etc.)
	AssetTypeAlgorithm = "algorithm"

	// AssetTypeProtocol represents cryptographic protocols (TLS, SSH, IPsec, etc.)
	AssetTypeProtocol = "protocol"

	// AssetTypeCertificate represents X.509 certificates and TLS certificates.
	AssetTypeCertificate = "certificate"

	// AssetTypeRelatedCryptoMaterial represents keys, tokens, secrets, passwords, digests, IVs.
	AssetTypeRelatedCryptoMaterial = "related-crypto-material"

	scanossCertificateSerialNumberPropertyName = "scanoss:certificateSerialNumber"
	scanossCertificateTypePropertyName         = "scanoss:certificateType"
	scanossProtocolTypePropertyName            = "scanoss:protocolType"

	// CycloneDX 1.6 has no fingerprint field; its output keeps them here.
	scanossCertificateFingerprintPropertyName = "scanoss:certificateFingerprintSHA256"
	scanossPublicKeyFingerprintPropertyName   = "scanoss:publicKeyFingerprintSHA256"

	// On a component whose findings do not all have its PQC dates: that these
	// are the soonest, and the curve or key size they belong to.
	scanossPQCDateScopePropertyName     = "scanoss:pqcDateScope"
	pqcDateScopeSoonest                 = "soonest-in-group"
	scanossPQCDateParameterPropertyName = "scanoss:pqcDateParameter"
)

// Converter transforms interim reports to CycloneDX BOM format.
type Converter struct {
	algorithmMapper     *AlgorithmMapper
	relatedCryptoMapper *RelatedCryptoMapper
	validator           *Validator
	aggregator          *Aggregator
}

// NewConverter creates a new CBOM converter with all required mappers.
func NewConverter() *Converter {
	return &Converter{
		algorithmMapper:     NewAlgorithmMapper(),
		relatedCryptoMapper: NewRelatedCryptoMapper(),
		validator:           NewValidator(),
		aggregator:          NewAggregator(),
	}
}

// Convert transforms an interim report to a CycloneDX BOM.
// It aggregates assets by identity and builds evidence for each occurrence.
// Returns the BOM and any validation errors.
// Convert consumes only a report which has crossed oid.PrepareReport. A raw
// InterimReport is intentionally not assignable here.
func (c *Converter) Convert(report *oid.ResolvedReport) (*cdx.BOM, error) {
	if report == nil {
		return nil, fmt.Errorf("report cannot be nil")
	}
	log.Info().Msg("Starting conversion to CycloneDX CBOM format")

	// Aggregate assets by identity
	aggregatedAssets, err := c.aggregator.AggregateResolvedAssets(report)
	if err != nil {
		return nil, fmt.Errorf("failed to aggregate assets: %w", err)
	}

	c.aggregator.SortAssets(aggregatedAssets)

	log.Info().
		Int("total_occurrences", countResolvedTotalAssets(report)).
		Int("unique_assets", len(aggregatedAssets)).
		Msg("Asset aggregation complete")

	// Create BOM with metadata
	bom := &cdx.BOM{
		BOMFormat:    "CycloneDX",
		SpecVersion:  cdx.SpecVersion1_7,
		SerialNumber: generateSerialNumber(),
		Version:      1,
		Metadata:     c.buildResolvedMetadata(report),
	}

	// Convert aggregated assets to components
	components := []cdx.Component{}
	skippedCount := 0
	libraries := dependencyLibraries{}

	for _, aggregated := range aggregatedAssets {
		component, err := c.convertAggregatedAsset(&aggregated)
		if err != nil {
			ruleID := ""
			if len(aggregated.ReferenceAsset.Rules) > 0 {
				ruleID = aggregated.ReferenceAsset.Rules[0].ID
			}
			log.Info().
				Str("name", aggregated.Name).
				Str("assetType", aggregated.AssetType).
				Str("ruleID", ruleID).
				Msg("Skipping aggregated asset - conversion failed")
			skippedCount++
			continue
		}

		components = append(components, *component)
		libraries.add(component.BOMRef, aggregated.Occurrences)
	}

	components = append(components, libraries.components()...)
	bom.Components = &components
	if dependencies := libraries.dependencies(); len(dependencies) > 0 {
		bom.Dependencies = &dependencies
	}

	log.Info().
		Int("unique_assets", len(aggregatedAssets)).
		Int("converted", len(components)).
		Int("skipped", skippedCount).
		Msg("Conversion complete")

	// Validate the generated BOM
	if err := c.validator.Validate(bom); err != nil {
		return nil, fmt.Errorf("BOM validation failed: %w", err)
	}

	log.Info().Msg("BOM validation successful")

	return bom, nil
}

// convertAggregatedAsset converts an aggregated cryptographic asset to a CycloneDX component.
// This builds a single component with evidence tracking all occurrences and detection methods.
func (c *Converter) convertAggregatedAsset(aggregated *AggregatedAsset) (*cdx.Component, error) {
	var baseComponent *cdx.Component
	var err error
	componentName := aggregated.Name

	switch aggregated.AssetType {
	case AssetTypeAlgorithm:
		baseComponent, err = c.algorithmMapper.MapToComponentWithEvidence(
			aggregated.ReferenceAsset,
		)

	case AssetTypeRelatedCryptoMaterial:
		baseComponent, err = c.relatedCryptoMapper.MapToComponentWithEvidence(
			aggregated.ReferenceAsset,
		)

	case AssetTypeProtocol:
		asset := aggregated.ReferenceAsset
		rawProtocolType := asset.Metadata["protocolType"]
		protocolType := strings.ToLower(strings.TrimSpace(rawProtocolType))
		if protocolType == "" {
			return nil, fmt.Errorf("converter: missing required field 'protocolType'")
		}
		protocolVersion := strings.TrimSpace(asset.Metadata["protocolVersion"])
		protocolProperties := &cdx.CryptoProtocolProperties{Version: protocolVersion}

		switch cdx.CryptoProtocolType(protocolType) {
		case cdx.CryptoProtocolTypeTLS,
			cdx.CryptoProtocolTypeSSH,
			cdx.CryptoProtocolTypeIPSec,
			cdx.CryptoProtocolTypeIKE,
			cdx.CryptoProtocolTypeSSTP,
			cdx.CryptoProtocolTypeWPA,
			cdx.CryptoProtocolTypeOther,
			cdx.CryptoProtocolTypeUnknown,
			cdx.CryptoProtocolTypeDTLS, cdx.CryptoProtocolTypeQUIC, cdx.CryptoProtocolTypeEAPAKA, cdx.CryptoProtocolTypeEAPAKAPrime, cdx.CryptoProtocolTypePRINS, cdx.CryptoProtocolType5GAKA:
			protocolProperties.Type = cdx.CryptoProtocolType(protocolType)
		default:
			// CycloneDX 1.7 has no enum value for this protocol, so preserve the
			// source value as a SCANOSS property instead of inventing an enum.
		}

		baseComponent = &cdx.Component{
			Type:   cdx.ComponentTypeCryptographicAsset,
			BOMRef: generateBOMRef(),
			CryptoProperties: &cdx.CryptoProperties{
				AssetType:          cdx.CryptoAssetTypeProtocol,
				ProtocolProperties: protocolProperties,
			},
		}
		if protocolProperties.Type == "" {
			addCustomProperty(baseComponent, scanossProtocolTypePropertyName, rawProtocolType)
		}
		componentName = protocolType
		if protocolVersion != "" {
			componentName += "-" + protocolVersion
		}
		componentName = fileCipherSuite(protocolProperties, asset, componentName)

	case AssetTypeCertificate:
		asset := aggregated.ReferenceAsset
		serialNumber := strings.TrimSpace(asset.Metadata["certificateSerialNumber"])
		componentName = serialNumber
		if componentName == "" {
			componentName = certificateDisplayName(asset.Metadata)
		}

		baseComponent = &cdx.Component{
			Type:   cdx.ComponentTypeCryptographicAsset,
			BOMRef: generateBOMRef(),
			CryptoProperties: &cdx.CryptoProperties{
				AssetType: cdx.CryptoAssetTypeCertificate,
				CertificateProperties: &cdx.CertificateProperties{
					CertificateFormat: asset.Metadata["certificateFormat"],
				},
			},
		}
		componentName = fileCertificate(baseComponent.CryptoProperties.CertificateProperties, asset, componentName)
		addCustomProperty(baseComponent, scanossCertificateSerialNumberPropertyName, asset.Metadata["certificateSerialNumber"])
		addCustomProperty(baseComponent, scanossCertificateTypePropertyName, asset.Metadata["certificateType"])

	default:
		return nil, fmt.Errorf("unsupported asset type '%s'", aggregated.AssetType)
	}

	if err != nil {
		return nil, err
	}

	baseComponent.Name = componentName
	baseComponent.Evidence = c.buildEvidence(aggregated)
	if aggregated.AssetType == AssetTypeAlgorithm || aggregated.AssetType == AssetTypeRelatedCryptoMaterial ||
		aggregated.AssetType == AssetTypeProtocol {
		addPQCProperties(baseComponent, aggregated)
		addClassicalProperties(baseComponent, aggregated)
	}

	if aggregated.AssetType == AssetTypeAlgorithm {
		mergeCryptoFunctions(baseComponent, aggregated.CryptoFunctions)
	}

	return baseComponent, nil
}

// addPQCProperties writes the group's post-quantum classification as flat
// properties: the one with the soonest NIST dates among its assets, each the
// report's own when it is current, recomputed when an older dataset produced
// it or the report predates scan format 1.8.
//
// A protocol component carries them too (roadmap#72): a TLS finding whose
// project configures no groups is classified from its library's defaults, and
// that verdict is what the CBOM is being asked for. A protocol the dataset
// cannot speak for classifies to nothing and writes no properties, exactly as
// before.
func addPQCProperties(component *cdx.Component, aggregated *AggregatedAsset) {
	for _, p := range pqc.Properties(aggregated.PQC) {
		addCustomProperty(component, p.Name, p.Value)
	}
	// Only a vulnerable asset has dates to mark.
	if aggregated.PQCMixed && aggregated.PQC.Status == string(pqcdataset.Vulnerable) {
		omitParameter(component)
		addCustomProperty(component, scanossPQCDateScopePropertyName, pqcDateScopeSoonest)
		addCustomProperty(component, scanossPQCDateParameterPropertyName, aggregated.PQCParameter)
	}
}

// omitParameter removes what states one parameter for a whole group whose
// findings have different ones.
func omitParameter(component *cdx.Component) {
	crypto := component.CryptoProperties
	if crypto.AlgorithmProperties != nil {
		crypto.AlgorithmProperties.ParameterSetIdentifier = ""
	}
	if oid.NamesParameter(crypto.OID) {
		crypto.OID = ""
	}
	if component.Properties != nil {
		*component.Properties = slices.DeleteFunc(*component.Properties, func(p cdx.Property) bool {
			return p.Name == scanossCurvePropertyName
		})
	}
}

// addClassicalProperties writes the group's classical security assessment
// beside the PQC properties: the most severe among its assets, each under the
// same recompute rule as PQC (the report's own when it is current, recomputed
// when an older dataset produced it or the report predates scan format 1.11).
func addClassicalProperties(component *cdx.Component, aggregated *AggregatedAsset) {
	for _, p := range pqc.ClassicalProperties(aggregated.Classical) {
		addCustomProperty(component, p.Name, p.Value)
	}
}

// mergeCryptoFunctions overwrites the component's CycloneDX CryptoFunctions
// array and scanoss:cryptoFunction property with the full set of raw function
// values collected across every asset in the aggregated group, when that set
// has more than one distinct value. The mapper already set both fields from a
// single ReferenceAsset; when two rules share one algorithm identity but carry
// different operations (e.g. AESEngine.init synthesized as both encrypt and
// decrypt at the same declaration site), that single-value baseline is
// replaced here so no signal is silently dropped by aggregation.
func mergeCryptoFunctions(component *cdx.Component, rawFunctions []string) {
	if len(rawFunctions) < 2 || component.CryptoProperties == nil {
		return // Nothing to merge; the mapper's single-function baseline stands.
	}
	algProps := component.CryptoProperties.AlgorithmProperties
	if algProps == nil {
		return
	}

	// Distinct raw values can normalize to the same enum (e.g. "hash" and
	// "digest" both map to digest), so dedup by the mapped value.
	functions := make([]cdx.CryptoFunction, 0, len(rawFunctions))
	seen := make(map[cdx.CryptoFunction]struct{}, len(rawFunctions))
	for _, raw := range rawFunctions {
		fn, ok := mapRawCryptoFunctionToCycloneDX(raw)
		if !ok {
			continue
		}
		if _, dup := seen[fn]; dup {
			continue
		}
		seen[fn] = struct{}{}
		functions = append(functions, fn)
	}
	if len(functions) > 0 {
		algProps.CryptoFunctions = &functions
	}

	setCryptoFunctionProperty(component, strings.Join(rawFunctions, ","))
}

// setCryptoFunctionProperty replaces the scanoss:cryptoFunction property value
// in place (or adds it if absent for some reason) instead of appending a
// duplicate alongside the single-value one the mapper already added.
func setCryptoFunctionProperty(component *cdx.Component, value string) {
	if component.Properties == nil {
		addCustomProperty(component, scanossCryptoFunctionPropertyName, value)
		return
	}
	for i := range *component.Properties {
		if (*component.Properties)[i].Name == scanossCryptoFunctionPropertyName {
			(*component.Properties)[i].Value = value
			return
		}
	}
	addCustomProperty(component, scanossCryptoFunctionPropertyName, value)
}

// buildEvidence constructs the evidence structure with occurrences and identities.
func (c *Converter) buildEvidence(aggregated *AggregatedAsset) *cdx.Evidence {
	// Sort occurrences by FilePath first, then by Line for deterministic output
	c.sortOccurrences(aggregated.Occurrences)

	occurrences := make([]cdx.EvidenceOccurrence, 0, len(aggregated.Occurrences))
	for _, occ := range aggregated.Occurrences {
		occurrence := cdx.EvidenceOccurrence{
			Location: occ.FilePath,
		}

		if occ.StartLine > 0 {
			occurrence.Line = &occ.StartLine
		}

		if occ.Match != "" {
			cleanedMatch := strings.Join(strings.Fields(occ.Match), " ")
			occurrence.AdditionalContext = fmt.Sprintf("scanoss:match,%s", cleanedMatch)
		}

		occurrences = append(occurrences, occurrence)
	}

	// Build identity array
	identities := make([]cdx.EvidenceIdentity, 0, len(aggregated.Identities))
	for _, identity := range aggregated.Identities {
		methods := []cdx.EvidenceIdentityMethod{}

		confidence := float32(identity.Confidence)

		if identity.RuleID != "" {
			// CycloneDX names no technique for reading a configuration file.
			technique := cdx.EvidenceIdentityTechniqueSourceCodeAnalysis
			if identity.FromFile {
				technique = cdx.EvidenceIdentityTechniqueOther
			}
			methods = append(methods, cdx.EvidenceIdentityMethod{
				Technique:  technique,
				Value:      fmt.Sprintf("scanoss:ruleid,%s", identity.RuleID),
				Confidence: &confidence,
			})
		}

		identities = append(identities, cdx.EvidenceIdentity{
			Field:      cdx.EvidenceIdentityFieldTypeName,
			Methods:    &methods,
			Confidence: &confidence,
		})
	}

	evidence := &cdx.Evidence{}

	if len(occurrences) > 0 {
		evidence.Occurrences = &occurrences
	}

	if len(identities) > 0 {
		evidence.Identity = &cdx.EvidenceIdentityChoice{Identities: &identities}
	}

	return evidence
}

// buildResolvedMetadata reads only the resolved report projection.
func (c *Converter) buildResolvedMetadata(report *oid.ResolvedReport) *cdx.Metadata {
	timestamp := time.Now().UTC().Format(time.RFC3339)
	return &cdx.Metadata{Timestamp: timestamp, Tools: &cdx.ToolsChoice{Components: &[]cdx.Component{{
		Type: cdx.ComponentTypeApplication, Name: report.Tool.Name, Version: report.Tool.Version, Group: "SCANOSS",
	}}}}
}

// generateSerialNumber creates a unique BOM serial number.
func generateSerialNumber() string {
	return fmt.Sprintf("urn:uuid:%s", uuid.New().String())
}

// certificateDisplayName names a certificate a scan found without a serial
// number, which static analysis never has: its type and format, such as
// "X.509 PEM certificate". Components need not have unique names (the BOM ref
// is the identity), so certificates found at different sites share it.
func certificateDisplayName(metadata map[string]string) string {
	parts := []string{}
	for _, key := range []string{"certificateType", "certificateFormat"} {
		value := strings.TrimSpace(metadata[key])
		if value != "" && !slices.Contains(parts, value) {
			parts = append(parts, value)
		}
	}
	return strings.Join(append(parts, "certificate"), " ")
}

// generateBOMRef creates a unique BOM reference for a component.
// For now we are using UUIDs. Leaving this function if we decide to use a different approach.
func generateBOMRef() string {
	return uuid.NewString()
}

func countResolvedTotalAssets(report *oid.ResolvedReport) int {
	return countFindingsAssets(report.Findings)
}

func countFindingsAssets(findings []entities.Finding) int {
	count := 0
	for _, finding := range findings {
		count += len(finding.CryptographicAssets)
	}
	return count
}

// sortOccurrences sorts occurrences by FilePath (primary) and Line (secondary).
func (c *Converter) sortOccurrences(occurrences []AssetOccurrence) {
	sort.Slice(occurrences, func(i, j int) bool {
		// Sort by FilePath first
		if occurrences[i].FilePath != occurrences[j].FilePath {
			return occurrences[i].FilePath < occurrences[j].FilePath
		}
		// If same file, sort by StartLine
		return occurrences[i].StartLine < occurrences[j].StartLine
	})
}

// fileCertificate fills the standard fields of a certificate read from a file,
// which carries what a code finding cannot know, and names it by its subject.
func fileCertificate(props *cdx.CertificateProperties, asset *entities.CryptographicAsset, name string) string {
	if asset.Origin != entities.OriginConfig {
		return name
	}
	md := asset.Metadata
	props.SerialNumber = md["certificateSerialNumber"]
	props.SubjectName = md["subject"]
	props.IssuerName = md["issuer"]
	props.NotValidBefore = md["notValidBefore"]
	props.NotValidAfter = md["notValidAfter"]
	props.Fingerprint = sha256Fingerprint(md["fingerprintSHA256"])
	if md["subject"] != "" {
		return md["subject"]
	}
	return name
}

// fileCipherSuite names the suite a file declares; code findings carry the
// raw suite expression in the same field, so only a file's names one.
func fileCipherSuite(props *cdx.CryptoProtocolProperties, asset *entities.CryptographicAsset, name string) string {
	suite := strings.TrimSpace(asset.Metadata["protocolCipherSuites"])
	if suite == "" || asset.Origin != entities.OriginConfig {
		return name
	}
	props.CipherSuites = &[]cdx.CipherSuite{{Name: suite}}
	return suite
}

// sha256Fingerprint is the hash when hex is a SHA-256 in hex, else nil.
func sha256Fingerprint(hex string) *cdx.Hash {
	if !sha256Hex.MatchString(hex) {
		return nil
	}
	return &cdx.Hash{Algorithm: cdx.HashAlgoSHA256, Value: hex}
}

var sha256Hex = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)
