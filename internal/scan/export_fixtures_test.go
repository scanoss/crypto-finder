// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: GPL-2.0-only

package scan

// Fixture plumbing only tests use: exports built straight from a
// DepScanResult, without the OID-prepared report the commands pass to
// ExportResolvedCallGraph and ExportResolvedGraphFragment.

import (
	"bufio"
	"fmt"
	"os"
	"sort"
	"time"

	"github.com/rs/zerolog/log"
	"github.com/scanoss/reach/callgraph"
	"github.com/scanoss/reach/graphfrag"

	"github.com/scanoss/crypto-finder/internal/engine"
	"github.com/scanoss/crypto-finder/internal/entities"
	"github.com/scanoss/crypto-finder/internal/utils"
)

func appendConditionedAsset(
	finding *entities.Finding,
	anchor entities.CryptographicAsset,
	rule engine.RuleCryptoMetadata,
	params []callGraphParameter,
	seen, existing map[string]struct{},
) bool {
	_, appended := specializeAnchor(finding, anchor, rule, params, seen, existing)
	return appended
}

// exportCallGraph is the raw fixture helper; production must use ExportResolvedCallGraph.
func exportCallGraph(path, format string, result *engine.DepScanResult) error {
	return exportCallGraphWithOptions(path, format, result, CallGraphExportOptions{})
}

func exportCallGraphWithOptions(path, format string, result *engine.DepScanResult, options CallGraphExportOptions) error {
	AssignOccurrenceKeys(result)
	return exportCallGraphProjectionWithOptions(path, format, result, options)
}

// exportCallGraphProjectionWithOptions reads a finalized report without modifying it.
func exportCallGraphProjectionWithOptions(path, format string, result *engine.DepScanResult, options CallGraphExportOptions) error {
	if result == nil {
		return fmt.Errorf("cannot export call graph: dep scan result is nil")
	}
	if result.CallGraph == nil {
		return fmt.Errorf("cannot export call graph: result.CallGraph is nil")
	}
	if result.Report == nil {
		return fmt.Errorf("cannot export call graph: result.Report is nil")
	}
	if format != callGraphJSONFormat {
		return fmt.Errorf("unsupported call graph format %q (supported: "+callGraphJSONFormat+")", format)
	}

	exportStart := time.Now()
	totalAssets := countExportFindingAssets(result.Report)
	log.Info().
		Str("file", path).
		Str("format", format).
		Int("finding_assets", totalAssets).
		Int("max_chains", graphfrag.ResolveMaxChains(options.MaxChains)).
		Bool("omit_crypto_entry_points", options.OmitCryptoEntryPoints).
		Bool("interned_frames", options.InternedFrames).
		Bool("project_reachability", options.ProjectReachability).
		Msg("Starting integration call graph export")

	buildStart := time.Now()
	payload, err := buildCallGraphExportV2ToFile(path, result, options)
	buildDuration := time.Since(buildStart)
	if err != nil {
		return err
	}

	log.Info().
		Str("file", path).
		Str("format", format).
		Int("functions", payload.ScanMetadata.FunctionCount).
		Int("edges", payload.ScanMetadata.EdgeCount).
		Int("findings", len(payload.FindingGraphs)).
		Dur("build_duration", buildDuration).
		Dur("total_duration", time.Since(exportStart)).
		Msg("Exported integration call graph")

	return nil
}

func buildCallGraphExportV2ToFile(path string, result *engine.DepScanResult, options CallGraphExportOptions) (callGraphExportV2, error) {
	ctxs := newCallGraphExportContextSet(result, result.Report.Findings, options)
	assets := callGraphExportAssets(result.Report)
	meta := buildCallGraphExportScanMeta(result)
	applyExportEcosystemsMeta(&meta, result, options)

	var streamed streamedCallGraphExport
	if err := utils.WriteFileAtomic(path, 0o600, func(file *os.File) error {
		bw := bufio.NewWriterSize(file, 1<<20)
		writer := graphFragmentJSONWriter{w: bw}
		var writeErr error
		streamed, writeErr = streamCallGraphExport(&writer, ctxs, assets, meta, options)
		return finishBufferedOutput(bw, writeErr)
	}); err != nil {
		return callGraphExportV2{}, fmt.Errorf("failed to write call graph to %s: %w", path, err)
	}

	return callGraphExportV2{
		SchemaVersion:     graphfrag.CallgraphExportSchemaVersion(options.InternedFrames),
		ScanMetadata:      meta,
		FindingGraphs:     make([]callGraphExportFinding, len(assets)),
		Functions:         streamed.functions,
		SupportingCalls:   streamed.supportingCalls,
		CryptoEntryPoints: streamed.entryPoints,
	}, nil
}

func callGraphExportAssets(report *entities.InterimReport) []callGraphExportAsset {
	if report == nil {
		return nil
	}
	return callGraphExportAssetsFromFindings(report.Findings)
}

func buildCallGraphExportV2(result *engine.DepScanResult) callGraphExportV2 {
	return buildCallGraphExportV2WithMaxChains(result, 0)
}

func buildCallGraphExportV2WithMaxChains(result *engine.DepScanResult, maxChains int) callGraphExportV2 {
	AssignOccurrenceKeys(result)
	ctx := newExportBuildContextWithMaxChains(result, maxChains)
	totalAssets := countExportFindingAssets(result.Report)

	out := callGraphExportV2{
		SchemaVersion: callGraphSchemaVersion,
		ScanMetadata: callGraphExportScanMeta{
			Ecosystem:     result.Ecosystem,
			RootModule:    result.RootModule,
			ExportedAt:    time.Now().UTC().Format(time.RFC3339),
			FunctionCount: len(result.CallGraph.Functions),
			EdgeCount:     countCallGraphEdges(result.CallGraph),
		},
		FindingGraphs: make([]callGraphExportFinding, 0),
	}

	if result.Report != nil {
		out.ScanMetadata.ToolName = result.Report.Tool.Name
		out.ScanMetadata.ToolVersion = result.Report.Tool.Version
	}
	if result.Ecosystem == ecosystemJava && result.CallGraph != nil && result.CallGraph.JavaPlatformSignatures != nil {
		meta := result.CallGraph.JavaPlatformSignatures
		out.ScanMetadata.JavaRequestedJDKMajor = meta.RequestedMajor
		out.ScanMetadata.JavaRuntimeVersion = meta.RuntimeVersion
		used := meta.SignaturesUsed
		out.ScanMetadata.JavaPlatformSignaturesUsed = &used
		out.ScanMetadata.JavaPlatformSignatureSource = meta.SignatureSource
		out.ScanMetadata.JavaPlatformSignatureUnavailableReason = meta.UnavailableReason
	}

	// containingByFinding remembers where each finding sits so the entry-point
	// pass below can resolve its containing function after supporting calls
	// have been deduped.
	type findingSite struct {
		findingID  string
		filePath   string
		dependency *entities.DependencyInfo
		startLine  int
		startCol   int
	}
	var sites []findingSite

	processedAssets := 0
	buildStart := time.Now()
	for _, finding := range result.Report.Findings {
		for i := range finding.CryptographicAssets {
			asset := finding.CryptographicAssets[i]
			sites = append(sites, findingSite{
				findingID:  asset.FindingID,
				filePath:   finding.FilePath,
				dependency: asset.DependencyInfo,
				startLine:  asset.StartLine,
				startCol:   asset.StartCol,
			})
			if log.Debug().Enabled() {
				log.Debug().
					Str("finding_id", asset.FindingID).
					Str("file", finding.FilePath).
					Int("start_line", asset.StartLine).
					Int("processed", processedAssets+1).
					Int("total", totalAssets).
					Msg("Building finding graph")
			}
			// Derive once: the per-finding supporting calls are the precise
			// finding->supporting link. Capture their ids onto the finding_graph
			// HERE — the top-level slice is deduped across findings (line ~375)
			// and loses which finding each call belongs to.
			supporting := deriveSupportingCallsForFinding(ctx, finding, asset)
			fg := buildFindingGraph(ctx, finding, asset)
			fg.SupportingCallIDs = supportingCallIDsOf(supporting)
			out.FindingGraphs = append(out.FindingGraphs, fg)
			out.SupportingCalls = append(out.SupportingCalls, supporting...)
			processedAssets++
			if processedAssets%callGraphExportProgress == 0 || processedAssets == totalAssets {
				log.Info().
					Int("processed", processedAssets).
					Int("total", totalAssets).
					Dur("elapsed", time.Since(buildStart)).
					Msg("Building integration call graph export")
			}
		}
	}

	sort.SliceStable(out.FindingGraphs, func(i, j int) bool {
		return out.FindingGraphs[i].FindingID < out.FindingGraphs[j].FindingID
	})

	out.SupportingCalls = dedupSupportingCalls(out.SupportingCalls)
	sort.SliceStable(out.SupportingCalls, func(i, j int) bool {
		return out.SupportingCalls[i].SupportingID < out.SupportingCalls[j].SupportingID
	})
	out.CryptoEntryPoints = buildCryptoEntryPoints(ctx, out.FindingGraphs, out.SupportingCalls, func(findingID string) *callgraph.FunctionDecl {
		for i := range sites {
			if sites[i].findingID == findingID {
				return ctx.findContainingFunctionByFinding(sites[i].filePath, sites[i].dependency, sites[i].startLine, sites[i].startCol)
			}
		}
		return nil
	})
	for i := range out.CryptoEntryPoints {
		out.CryptoEntryPoints[i].ErasedSignature = erasedSignatureForFunctionKey(ctx, out.CryptoEntryPoints[i].FunctionKey)
	}
	for i := range out.SupportingCalls {
		out.SupportingCalls[i].ErasedSignature = erasedSignatureForFunctionKey(ctx, out.SupportingCalls[i].FunctionKey)
	}

	out.Functions = internLiveCatalog(out.FindingGraphs)
	return out
}

func internLiveCatalog(graphs []callGraphExportFinding) []graphfrag.ExportInternedFunction {
	intern := graphfrag.FunctionInterner{}
	for i := range graphs {
		internLiveFindingGraph(&intern, &graphs[i])
	}
	return intern.Functions()
}

// buildCryptoEntryPoints creates an O(1) lookup from function name to reachable
// crypto operations, derived from reverse reachability over the call graph
// (issue #249). kb is consulted (issue-103 WU3) to populate parameter_roles on
// entries whose function+arity matches a contract; nil kb skips that enrichment.
//
// containingFor resolves a finding's containing function; the two live builders
// reach it differently, so they supply it rather than duplicating the lookup.
func buildCryptoEntryPoints(
	ctx *exportBuildContext,
	findingGraphs []callGraphExportFinding,
	supportingCalls []callGraphSupportingCall,
	containingFor func(findingID string) *callgraph.FunctionDecl,
) []callGraphCryptoEntryPoint {
	index := make(map[string]*entryPointData)
	roots := make(map[string]bool)
	supportingByID := make(map[string]callGraphSupportingCall, len(supportingCalls))
	for i := range supportingCalls {
		if supportingCalls[i].SupportingID != "" {
			supportingByID[supportingCalls[i].SupportingID] = supportingCalls[i]
		}
	}
	referencedSupporting := make(map[string]struct{}, len(supportingByID))
	for i := range findingGraphs {
		// An entry point is something user code reaches. A finding the tracer
		// proved unreachable contributes none: publishing its containing function
		// here would list a function nothing calls beside the ones that really run,
		// with nothing to tell them apart. Reachable is nil on the mine path, where
		// a chainless finding means "graph root" — a library's public API, and its
		// most important entry point — so that case is deliberately not filtered.
		if findingGraphs[i].Reachable != nil && !*findingGraphs[i].Reachable {
			claimSupportingCalls(referencedSupporting, &findingGraphs[i])
			continue
		}
		containingFn := containingFor(findingGraphs[i].FindingID)
		addFindingGraphReachSetToEntryPointIndex(
			ctx, index, &findingGraphs[i], containingFn, supportingByID, referencedSupporting)
		markReachSetRoots(ctx, roots, containingFn)
	}
	for i := range supportingCalls {
		if _, ok := referencedSupporting[supportingCalls[i].SupportingID]; ok {
			continue
		}
		addSupportingCallToEntryPointIndex(index, supportingCalls[i])
	}
	out := flattenEntryPointIndex(ctx.kb, index)
	for i := range out {
		if roots[out[i].FunctionKey] {
			out[i].Root = true
		}
	}
	return out
}

func countExportFindingAssets(report *entities.InterimReport) int {
	if report == nil {
		return 0
	}

	total := 0
	for _, finding := range report.Findings {
		total += len(finding.CryptographicAssets)
	}
	return total
}

// dedupSupportingCalls removes duplicate supporting-call entries by SupportingID.
// The same lifecycle call can be derived from multiple findings that share a
// crypto object; we keep the first occurrence, folding each later claimant's
// rule-declared key-length conflict into it so no conflict is lost.
func dedupSupportingCalls(calls []callGraphSupportingCall) []callGraphSupportingCall {
	if len(calls) <= 1 {
		return calls
	}
	seen := make(map[string]int, len(calls))
	out := make([]callGraphSupportingCall, 0, len(calls))
	for i := range calls {
		c := &calls[i]
		if kept, exists := seen[c.SupportingID]; exists {
			mergeRuleKeyLengthConflict(supportingCallKeyLength(&out[kept]), supportingCallKeyLength(c))
			continue
		}
		seen[c.SupportingID] = len(out)
		out = append(out, *c)
	}
	return out
}

// exportGraphFragment is the raw fixture helper; production must use ExportResolvedGraphFragment.
func exportGraphFragment(path string, result *engine.DepScanResult) error {
	if result == nil {
		return fmt.Errorf("scan: cannot export graph fragment: dep scan result is nil")
	}
	if result.CallGraph == nil {
		return fmt.Errorf("scan: cannot export graph fragment: result.CallGraph is nil")
	}

	AssignOccurrenceKeys(result)
	if err := writeGraphFragmentJSONFile(path, result); err != nil {
		return fmt.Errorf("scan: failed to write graph fragment to %s: %w", path, err)
	}
	return nil
}

func writeGraphFragmentJSONFile(path string, result *engine.DepScanResult) error {
	var findings []entities.Finding
	var toolName, toolVersion, rulesVersion string
	if result != nil && result.Report != nil {
		findings = result.Report.Findings
		toolName = result.Report.Tool.Name
		toolVersion = result.Report.Tool.Version
		rulesVersion = result.Report.Rules.Version
	}
	return utils.WriteFileAtomic(path, 0o600, func(file *os.File) error {
		return writeGraphFragmentWithFindings(file, result, findings, toolName, toolVersion, rulesVersion)
	})
}

// buildGraphFragmentExport is the raw fixture helper; production must use BuildGraphFragmentExport.
func buildGraphFragmentExport(result *engine.DepScanResult) graphfrag.GraphFragmentExport {
	AssignOccurrenceKeys(result)
	return buildGraphFragmentProjection(result)
}

// buildGraphFragmentProjection reads finalized report data without mutating it.
func buildGraphFragmentProjection(result *engine.DepScanResult) graphfrag.GraphFragmentExport {
	var findings []entities.Finding
	var toolName, toolVersion, rulesVersion string
	if result != nil && result.Report != nil {
		findings = result.Report.Findings
		toolName = result.Report.Tool.Name
		toolVersion = result.Report.Tool.Version
		rulesVersion = result.Report.Rules.Version
	}
	return buildGraphFragmentWithFindings(result, findings, toolName, toolVersion, rulesVersion)
}
