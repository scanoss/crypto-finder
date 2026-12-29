// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: GPL-2.0-only

package scan

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"time"

	"github.com/scanoss/reach/callgraph"
	"github.com/scanoss/reach/callgraph/contracts"
	"github.com/scanoss/reach/fragbuild"
	"github.com/scanoss/reach/graphfrag"
	"github.com/scanoss/reach/perf"

	"github.com/scanoss/crypto-finder/internal/cryptokb"
	"github.com/scanoss/crypto-finder/internal/engine"
	"github.com/scanoss/crypto-finder/internal/entities"
	"github.com/scanoss/crypto-finder/internal/oid"
	"github.com/scanoss/crypto-finder/internal/utils"
)

// The structural graph-fragment builder and compact wire writer live in
// github.com/scanoss/reach/fragbuild. This file maps DepScanResult onto
// fragbuild.Input and attaches crypto-finder's domain sections
// (crypto_annotations, supporting_calls, crypto_entry_points).

// ExportResolvedGraphFragment is the OID-safe graph-fragment command seam.
func ExportResolvedGraphFragment(path, format string, result *engine.DepScanResult, report *oid.ResolvedReport) error {
	if report == nil {
		return fmt.Errorf("scan: cannot export graph fragment: resolved report is nil")
	}
	if result == nil {
		return fmt.Errorf("scan: cannot export graph fragment: dep scan result is nil")
	}
	if result.CallGraph == nil {
		return fmt.Errorf("scan: cannot export graph fragment: result.CallGraph is nil")
	}
	if format != "json" {
		return fmt.Errorf("scan: unsupported graph fragment format %q (supported: json)", format)
	}
	if err := writeResolvedGraphFragmentJSONFile(path, result, report); err != nil {
		return fmt.Errorf("scan: failed to write graph fragment to %s: %w", path, err)
	}
	return nil
}

func writeResolvedGraphFragmentJSONFile(path string, result *engine.DepScanResult, report *oid.ResolvedReport) error {
	return utils.WriteFileAtomic(path, 0o600, func(file *os.File) error {
		return writeGraphFragmentWithFindings(file, result, report.Findings, report.Tool.Name, report.Tool.Version, report.Rules.Version)
	})
}

func writeGraphFragmentWithFindings(
	dst io.Writer,
	result *engine.DepScanResult,
	findings []entities.Finding,
	toolName, toolVersion, rulesVersion string,
) error {
	in := fragbuildInputForResult(result, toolName, toolVersion)
	return fragbuild.WriteCompactWithExtras(dst, in, func(
		functionIndex map[string]int,
		meta *graphfrag.GraphFragmentScanMetadata,
		writeField func(string, any) error,
	) error {
		meta.RulesVersion = rulesVersion
		ctx := newExportBuildContextWithFindings(result, findings, 0)
		span := perf.Start("export.graph_fragment.crypto")
		annotations, supporting, entries := materializeGraphFragmentCryptoFromFindings(ctx, result, findings, functionIndex)
		span.End()
		meta.CryptoOps = len(annotations)
		if len(annotations) > 0 {
			if err := writeField("crypto_annotations", annotations); err != nil {
				return err
			}
		}
		meta.SupportingCalls = len(supporting)
		if len(supporting) > 0 {
			if err := writeField("supporting_calls", supporting); err != nil {
				return err
			}
		}
		meta.CryptoEntryPoints = len(entries)
		if len(entries) > 0 {
			if err := writeField("crypto_entry_points", entries); err != nil {
				return err
			}
		}
		return nil
	})
}

// BuildGraphFragmentExport projects a dependency scan result onto the public
// graph-fragment export schema using reach/fragbuild for the structural graph
// and attaching crypto-finder's annotations when report carries findings.
func BuildGraphFragmentExport(result *engine.DepScanResult, report *oid.ResolvedReport) graphfrag.GraphFragmentExport {
	if result == nil || report == nil {
		return graphfrag.GraphFragmentExport{}
	}
	return buildGraphFragmentWithFindings(result, report.Findings, report.Tool.Name, report.Tool.Version, report.Rules.Version)
}

func buildGraphFragmentWithFindings(
	result *engine.DepScanResult,
	findings []entities.Finding,
	toolName, toolVersion, rulesVersion string,
) graphfrag.GraphFragmentExport {
	out := fragbuild.Build(fragbuildInputForResult(result, toolName, toolVersion))
	out.ScanMetadata.RulesVersion = rulesVersion
	if result == nil || result.CallGraph == nil {
		return out
	}
	functionIndex := make(map[string]int, len(out.Functions))
	for i := range out.Functions {
		functionIndex[out.Functions[i].Key] = i
	}
	ctx := newExportBuildContextWithFindings(result, findings, 0)
	out.CryptoAnnotations, out.SupportingCalls, out.CryptoEntryPoints = materializeGraphFragmentCryptoFromFindings(ctx, result, findings, functionIndex)
	out.ScanMetadata.CryptoOps = len(out.CryptoAnnotations)
	out.ScanMetadata.SupportingCalls = len(out.SupportingCalls)
	out.ScanMetadata.CryptoEntryPoints = len(out.CryptoEntryPoints)
	return out
}

func fragbuildInputForResult(result *engine.DepScanResult, toolName, toolVersion string) fragbuild.Input {
	if result == nil {
		return fragbuild.Input{ToolName: toolName, ToolVersion: toolVersion}
	}
	var deps []fragbuild.Dependency
	if len(result.Dependencies) > 0 {
		deps = make([]fragbuild.Dependency, 0, len(result.Dependencies))
		for _, dep := range result.Dependencies {
			if dep.Dir == "" {
				continue
			}
			deps = append(deps, fragbuild.Dependency{
				Module:  dep.Module,
				Version: dep.Version,
				Dir:     filepath.Clean(dep.Dir),
				Files:   dep.Files,
			})
		}
	}
	var kb *contracts.KnowledgeBase
	if loaded, err := cryptokb.Load(result.Ecosystem); err == nil {
		kb = loaded
	}
	return fragbuild.Input{
		Graph:        result.CallGraph,
		Ecosystem:    result.Ecosystem,
		RootModule:   result.RootModule,
		ProjectRoot:  result.ProjectRoot,
		Dependencies: deps,
		UserPackages: exportUserPackages(result),
		KB:           kb,
		ToolName:     toolName,
		ToolVersion:  toolVersion,
	}
}

func buildResolvedGraphFragmentScanMetadata(result *engine.DepScanResult, report *oid.ResolvedReport) graphfrag.GraphFragmentScanMetadata {
	meta := buildGraphFragmentScanMetadata(result)
	meta.ToolName, meta.ToolVersion, meta.RulesVersion = report.Tool.Name, report.Tool.Version, report.Rules.Version
	return meta
}

func buildGraphFragmentScanMetadata(result *engine.DepScanResult) graphfrag.GraphFragmentScanMetadata {
	meta := graphfrag.GraphFragmentScanMetadata{
		Ecosystem:        result.Ecosystem,
		RootModule:       result.RootModule,
		GraphAlgoVersion: graphfrag.GraphAlgoVersionFor(result.Ecosystem),
		ExportedAt:       time.Now().UTC().Format(time.RFC3339),
	}
	if result.Report != nil {
		meta.ToolName = result.Report.Tool.Name
		meta.ToolVersion = result.Report.Tool.Version
		meta.RulesVersion = result.Report.Rules.Version
	}
	meta.EntryKinds = result.CallGraph != nil
	meta.AbstractMethods = result.CallGraph != nil && (result.Ecosystem == ecosystemJava || result.Ecosystem == ecosystemPython || result.Ecosystem == ecosystemRust)
	return meta
}

// graphFragmentJSONWriter streams top-level JSON fields and arrays for the
// callgraph export (--export-callgraph in export.go).
type graphFragmentJSONWriter struct {
	w         *bufio.Writer
	needComma bool
}

func (w *graphFragmentJSONWriter) startArrayField(name string) error {
	if err := w.startField(name); err != nil {
		return err
	}
	_, err := w.w.WriteString("[")
	return err
}

func (w *graphFragmentJSONWriter) writeArrayElement(index int, value any) error {
	if index == 0 {
		if _, err := w.w.WriteString("\n    "); err != nil {
			return err
		}
	} else if _, err := w.w.WriteString(",\n    "); err != nil {
		return err
	}
	return writeJSONValue(w.w, value)
}

func (w *graphFragmentJSONWriter) endArrayField(count int) error {
	if count == 0 {
		_, err := w.w.WriteString("]")
		return err
	}
	_, err := w.w.WriteString("\n  ]")
	return err
}

func (w *graphFragmentJSONWriter) writeField(name string, value any) error {
	if err := w.startField(name); err != nil {
		return err
	}
	return writeJSONValue(w.w, value)
}

func writeGraphFragmentArrayField[T any](w *graphFragmentJSONWriter, name string, values []T, omitEmpty bool) error {
	if omitEmpty && len(values) == 0 {
		return nil
	}
	if err := w.startArrayField(name); err != nil {
		return err
	}
	for i := range values {
		if err := w.writeArrayElement(i, values[i]); err != nil {
			return err
		}
	}
	return w.endArrayField(len(values))
}

func (w *graphFragmentJSONWriter) startField(name string) error {
	if w.needComma {
		if _, err := w.w.WriteString(",\n"); err != nil {
			return err
		}
	}
	w.needComma = true
	_, err := fmt.Fprintf(w.w, "  %q: ", name)
	return err
}

func writeJSONValue(dst io.Writer, value any) error {
	trimmer := trailingNewlineTrimmer{dst: dst}
	enc := json.NewEncoder(&trimmer)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(value); err != nil {
		return err
	}
	return trimmer.Flush()
}

type trailingNewlineTrimmer struct {
	dst     io.Writer
	held    byte
	hasHeld bool
}

func (w *trailingNewlineTrimmer) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if w.hasHeld {
		if _, err := w.dst.Write([]byte{w.held}); err != nil {
			return 0, err
		}
		w.hasHeld = false
	}
	if len(p) > 1 {
		if _, err := w.dst.Write(p[:len(p)-1]); err != nil {
			return 0, err
		}
	}
	w.held = p[len(p)-1]
	w.hasHeld = true
	return len(p), nil
}

func (w *trailingNewlineTrimmer) Flush() error {
	if !w.hasHeld {
		return nil
	}
	if w.held == '\n' {
		w.hasHeld = false
		return nil
	}
	_, err := w.dst.Write([]byte{w.held})
	w.hasHeld = false
	return err
}

// convertCallGraphParameterToFragment converts an internal callGraphParameter
// into the equivalent GraphFragmentParameter for crypto_call.parameters[].
func convertCallGraphParameterToFragment(p callGraphParameter) graphfrag.GraphFragmentParameter {
	fp := graphfrag.GraphFragmentParameter{
		ParameterIndex:     p.ParameterIndex,
		Keyword:            p.Keyword,
		Type:               p.Type,
		VariableName:       p.VariableName,
		ArgumentExpression: p.ArgumentExpression,
		ResolvedValue:      p.ResolvedValue,
	}
	for i := range p.SourceNodes {
		fp.SourceNodes = append(fp.SourceNodes, convertExportSourceNodeToFragment(p.SourceNodes[i]))
	}
	return fp
}

// convertExportSourceNodeToFragment converts an internal exportSourceNode into
// the equivalent GraphFragmentSourceNode (recursive).
func convertExportSourceNodeToFragment(n exportSourceNode) graphfrag.GraphFragmentSourceNode {
	fsn := graphfrag.GraphFragmentSourceNode{
		Type:                n.Type,
		Name:                n.Name,
		DeclaredType:        n.DeclaredType,
		Value:               n.Value,
		CallTarget:          n.CallTarget,
		MayValues:           n.mayValues,
		MayValuesExhaustive: n.mayValuesExhaustive,
	}
	if n.ParameterIndex != nil {
		idx := *n.ParameterIndex
		fsn.ParameterIndex = &idx
	}
	if n.Location != nil {
		fsn.Location = &graphfrag.GraphFragmentSourceLoc{
			FilePath: n.Location.FilePath,
			Line:     n.Location.Line,
		}
	}
	for i := range n.SourceNodes {
		fsn.SourceNodes = append(fsn.SourceNodes, convertExportSourceNodeToFragment(n.SourceNodes[i]))
	}
	return fsn
}

func materializeGraphFragmentCryptoFromFindings(
	ctx *exportBuildContext,
	result *engine.DepScanResult,
	findings []entities.Finding,
	functionIndex map[string]int,
) (
	[]graphfrag.GraphFragmentCryptoOp,
	[]graphfrag.GraphFragmentSupporting,
	[]graphfrag.GraphFragmentCryptoEntryPoint,
) {
	if result == nil || result.CallGraph == nil {
		return nil, nil, nil
	}
	var annotations []graphfrag.GraphFragmentCryptoOp
	var supportingOut []graphfrag.GraphFragmentSupporting
	supportingSeen := make(map[string]bool)
	entries := make(map[string]*graphFragmentEntryPointData)

	findings = codeFindings(findings)
	prewarmTracebacks(ctx, findingContainingFunctions(ctx, findings))
	for _, finding := range findings {
		for i := range finding.CryptographicAssets {
			asset := finding.CryptographicAssets[i]
			op := buildGraphFragmentCryptoAnnotation(ctx, finding, asset)
			supportingCalls := deriveSupportingCallsForFinding(ctx, finding, asset)
			op.SupportingCallIDs = supportingCallIDsOf(supportingCalls)
			annotations = append(annotations, op)

			for j := range supportingCalls {
				sc := &supportingCalls[j]
				if !supportingSeen[sc.SupportingID] {
					supportingSeen[sc.SupportingID] = true
					supportingOut = append(supportingOut, fragmentSupportingFromInternal(*sc))
				}
			}

			chains := fragmentEntryPointChains(ctx, finding, asset)
			addGraphFragmentFindingReachability(entries, chains, asset.FindingID)
			for j := range supportingCalls {
				addGraphFragmentSupportingReachability(entries, chains, supportingCalls[j].SupportingID)
			}
		}
	}

	sort.SliceStable(annotations, func(i, j int) bool {
		if annotations[i].FunctionKey != annotations[j].FunctionKey {
			return annotations[i].FunctionKey < annotations[j].FunctionKey
		}
		if annotations[i].StartLine != annotations[j].StartLine {
			return annotations[i].StartLine < annotations[j].StartLine
		}
		return annotations[i].FindingID < annotations[j].FindingID
	})
	sort.SliceStable(supportingOut, func(i, j int) bool {
		return supportingOut[i].SupportingID < supportingOut[j].SupportingID
	})
	return annotations, supportingOut, flattenGraphFragmentEntryPoints(ctx.kb, entries, functionIndex)
}

func fragmentEntryPointChains(
	ctx *exportBuildContext,
	finding entities.Finding,
	asset entities.CryptographicAsset,
) [][]callGraphChainNode {
	containingFn := ctx.findContainingFunctionByFinding(finding.FilePath, asset.DependencyInfo, asset.StartLine, asset.StartCol)
	if containingFn == nil {
		return nil
	}
	if len(asset.ParameterConditions) == 0 {
		return cloneCallGraphChains(structuralCallChains(ctx, containingFn))
	}
	matchedOperation := buildMatchedOperation(asset)
	var cryptoCall *callGraphCalledFunction
	if matchedOperation != nil && matchedOperation.Kind == matchedOperationCall {
		cryptoCall = findCryptoCall(ctx, ctx.graph, containingFn, asset, asset.StartLine, asset.EndLine)
	}
	raw := structuralTracebackChains(ctx, containingFn)
	var chains [][]callGraphChainNode
	if len(raw) == 0 {
		node := buildChainNode(ctx, containingFn.ID, containingFn.FilePath)
		chains = [][]callGraphChainNode{{node}}
	} else {
		expanded, _ := expandCallChainCallSites(ctx, raw, callGraphExportMaxChains)
		chains = materializeCallChainNodes(ctx, expanded)
	}
	attachCryptoCall(chains, cryptoCall)
	var matchedCall *callGraphCalledFunction
	if cryptoCall != nil {
		matchedCall = ruleMatchedCall(ctx, containingFn, asset)
	}
	if isEntryPointAnchor(asset) {
		return filterEntryPointConditionedCallChains(chains, asset.ParameterConditions)
	}
	return filterConditionedCallChains(chains, asset.ParameterConditions, matchedCall)
}

func findingContainingFunctions(ctx *exportBuildContext, findings []entities.Finding) []*callgraph.FunctionDecl {
	var fns []*callgraph.FunctionDecl
	for _, finding := range findings {
		for i := range finding.CryptographicAssets {
			asset := &finding.CryptographicAssets[i]
			fns = append(fns, ctx.findContainingFunctionByFinding(finding.FilePath, asset.DependencyInfo, asset.StartLine, asset.StartCol))
		}
	}
	return fns
}

func fragmentSupportingFromInternal(internal callGraphSupportingCall) graphfrag.GraphFragmentSupporting {
	supportingCall := buildGraphFragmentCryptoCall(internal.SupportingCall)
	if supportingCall != nil {
		supportingCall.ResolvedKeyLength = internal.SupportingCall.ResolvedKeyLength
	}
	return graphfrag.GraphFragmentSupporting{
		SupportingID:       internal.SupportingID,
		FunctionKey:        internal.FunctionKey,
		FunctionName:       internal.FunctionName,
		CanonicalSignature: internal.CanonicalSignature,
		DisplaySymbol:      internal.DisplaySymbol,
		Aliases:            cloneStringSlice(internal.Aliases),
		Category:           internal.Category,
		FilePath:           internal.FilePath,
		StartLine:          internal.StartLine,
		EndLine:            internal.EndLine,
		MatchedOperation:   fragmentMatchedOperation(internal.MatchedOperation),
		SupportingCall:     supportingCall,
	}
}

type graphFragmentEntryPointData struct {
	functionKey        string
	functionName       string
	canonicalSignature string
	displaySymbol      string
	aliases            []string
	returnType         string
	parameterTypes     []string
	visibility         string
	ownerVisibility    string
	findings           map[string]graphfrag.GraphFragmentReachableFinding
	supporting         map[string]graphfrag.GraphFragmentReachableSupportingCall
	routes             map[string][]string
}

func addGraphFragmentFindingReachability(
	entries map[string]*graphFragmentEntryPointData,
	chains [][]callGraphChainNode,
	findingID string,
) {
	if findingID == "" {
		return
	}
	for _, chain := range chains {
		for pos := range chain {
			entry := ensureGraphFragmentEntryPoint(entries, &chain[pos])
			depth := len(chain) - pos
			existing, ok := entry.findings[findingID]
			if ok && depth >= existing.ChainDepth {
				continue
			}
			entry.findings[findingID] = graphfrag.GraphFragmentReachableFinding{
				FindingID:       findingID,
				ChainDepth:      depth,
				FindingGraphRef: findingID,
			}
			entry.routes[findingID] = chainNodeKeys(chain[pos:])
		}
	}
}

func addGraphFragmentSupportingReachability(
	entries map[string]*graphFragmentEntryPointData,
	chains [][]callGraphChainNode,
	supportingID string,
) {
	if supportingID == "" {
		return
	}
	for _, chain := range chains {
		for pos := range chain {
			entry := ensureGraphFragmentEntryPoint(entries, &chain[pos])
			depth := len(chain) - pos
			existing, ok := entry.supporting[supportingID]
			if ok && depth >= existing.ChainDepth {
				continue
			}
			entry.supporting[supportingID] = graphfrag.GraphFragmentReachableSupportingCall{
				SupportingID:      supportingID,
				ChainDepth:        depth,
				SupportingCallRef: supportingID,
			}
		}
	}
}

func chainNodeKeys(nodes []callGraphChainNode) []string {
	keys := make([]string, 0, len(nodes))
	for i := range nodes {
		key := nodes[i].FunctionKey
		if key == "" {
			return nil
		}
		keys = append(keys, key)
	}
	return keys
}

func ensureGraphFragmentEntryPoint(entries map[string]*graphFragmentEntryPointData, node *callGraphChainNode) *graphFragmentEntryPointData {
	key := node.FunctionKey
	if key == "" {
		key = node.CanonicalSignature
	}
	if key == "" {
		key = node.FunctionName
	}
	if entry := entries[key]; entry != nil {
		return entry
	}
	entry := &graphFragmentEntryPointData{
		functionKey:        key,
		functionName:       node.FunctionName,
		canonicalSignature: node.CanonicalSignature,
		displaySymbol:      node.DisplaySymbol,
		aliases:            cloneStringSlice(node.Aliases),
		returnType:         node.ReturnType,
		parameterTypes:     cloneStringSlice(node.ParameterTypes),
		visibility:         node.Visibility,
		ownerVisibility:    node.OwnerVisibility,
		findings:           make(map[string]graphfrag.GraphFragmentReachableFinding),
		supporting:         make(map[string]graphfrag.GraphFragmentReachableSupportingCall),
		routes:             make(map[string][]string),
	}
	entries[key] = entry
	return entry
}

func sortedKeys[V any](values map[string]V) []string {
	return fragbuild.SortedKeys(values)
}

func flattenGraphFragmentEntryPoints(
	kb *contracts.KnowledgeBase,
	entries map[string]*graphFragmentEntryPointData,
	functionIndex map[string]int,
) []graphfrag.GraphFragmentCryptoEntryPoint {
	if len(entries) == 0 {
		return nil
	}
	keys := fragbuild.SortedKeys(entries)
	out := make([]graphfrag.GraphFragmentCryptoEntryPoint, 0, len(keys))
	for _, key := range keys {
		entry := entries[key]
		out = append(out, graphfrag.GraphFragmentCryptoEntryPoint{
			FunctionKey:              entry.functionKey,
			FunctionName:             entry.functionName,
			CanonicalSignature:       entry.canonicalSignature,
			DisplaySymbol:            entry.displaySymbol,
			Aliases:                  cloneStringSlice(entry.aliases),
			ReturnType:               entry.returnType,
			ParameterTypes:           cloneStringSlice(entry.parameterTypes),
			Visibility:               entry.visibility,
			OwnerVisibility:          entry.ownerVisibility,
			ReachableFindings:        flattenGraphFragmentReachableFindings(entry.findings, entry.routes, functionIndex),
			ReachableSupportingCalls: flattenGraphFragmentReachableSupporting(entry.supporting),
			ParameterRoles:           toGraphFragmentParameterRoles(parameterRolesFromKB(kb, entry.functionName, entry.functionKey, len(entry.parameterTypes))),
		})
	}
	return out
}

func flattenGraphFragmentReachableFindings(
	values map[string]graphfrag.GraphFragmentReachableFinding,
	routes map[string][]string,
	functionIndex map[string]int,
) []graphfrag.GraphFragmentReachableFinding {
	if len(values) == 0 {
		return nil
	}
	keys := fragbuild.SortedKeys(values)
	out := make([]graphfrag.GraphFragmentReachableFinding, 0, len(keys))
	for _, key := range keys {
		finding := values[key]
		finding.Route = routeIndexes(routes[key], functionIndex)
		out = append(out, finding)
	}
	return out
}

func routeIndexes(route []string, functionIndex map[string]int) []int {
	if len(route) == 0 || functionIndex == nil {
		return nil
	}
	indexes := make([]int, 0, len(route))
	for _, key := range route {
		idx, ok := functionIndex[key]
		if !ok {
			return nil
		}
		indexes = append(indexes, idx)
	}
	return indexes
}

func flattenGraphFragmentReachableSupporting(values map[string]graphfrag.GraphFragmentReachableSupportingCall) []graphfrag.GraphFragmentReachableSupportingCall {
	if len(values) == 0 {
		return nil
	}
	keys := fragbuild.SortedKeys(values)
	out := make([]graphfrag.GraphFragmentReachableSupportingCall, 0, len(keys))
	for _, key := range keys {
		out = append(out, values[key])
	}
	return out
}

func buildGraphFragmentCryptoAnnotation(ctx *exportBuildContext, finding entities.Finding, asset entities.CryptographicAsset) graphfrag.GraphFragmentCryptoOp {
	matched := buildMatchedOperation(asset)
	op := buildBaseGraphFragmentCryptoAnnotation(finding, asset, matched)

	containingFn := ctx.findContainingFunctionByFinding(finding.FilePath, asset.DependencyInfo, asset.StartLine, asset.StartCol)
	if containingFn != nil {
		op.FunctionKey = containingFn.ID.String()
		attachGraphFragmentCryptoCall(ctx, containingFn, matched, asset, &op)
	}
	return op
}

func fragmentMatchedOperation(op *callGraphMatchedOperation) *graphfrag.GraphFragmentMatchedOp {
	if op == nil {
		return nil
	}
	return &graphfrag.GraphFragmentMatchedOp{
		Kind:       op.Kind,
		Symbol:     op.Symbol,
		Expression: op.Expression,
		Line:       op.Line,
	}
}

func buildBaseGraphFragmentCryptoAnnotation(
	finding entities.Finding,
	asset entities.CryptographicAsset,
	matched *callGraphMatchedOperation,
) graphfrag.GraphFragmentCryptoOp {
	op := graphfrag.GraphFragmentCryptoOp{
		FindingID:     asset.FindingID,
		OccurrenceKey: asset.OccurrenceKey,
		Expression:    asset.Match,
		FilePath:      finding.FilePath,
		StartLine:     asset.StartLine,
		EndLine:       asset.EndLine,
		OID:           asset.OID,
		Source:        asset.Source,
		PURL:          asset.PURL,
	}
	if len(asset.Rules) > 0 {
		op.RuleID = asset.Rules[0].ID
	}
	if matched != nil {
		op.Symbol = matched.Symbol
		if op.Expression == "" {
			op.Expression = matched.Expression
		}
		op.MatchedOperation = &graphfrag.GraphFragmentMatchedOp{
			Kind:       matched.Kind,
			Symbol:     matched.Symbol,
			Expression: matched.Expression,
			Line:       matched.Line,
		}
	}

	if len(asset.Metadata) > 0 {
		if raw, err := json.Marshal(asset.Metadata); err == nil {
			op.Metadata = raw
		}
	}
	return op
}

func attachGraphFragmentCryptoCall(
	ctx *exportBuildContext,
	containingFn *callgraph.FunctionDecl,
	matched *callGraphMatchedOperation,
	asset entities.CryptographicAsset,
	op *graphfrag.GraphFragmentCryptoOp,
) {
	if matched == nil || matched.Kind != matchedOperationCall {
		return
	}
	cryptoCall := findCryptoCall(ctx, ctx.graph, containingFn, asset, asset.StartLine, asset.EndLine)
	if cryptoCall == nil {
		return
	}
	op.Symbol = cryptoCall.FunctionName
	if op.MatchedOperation != nil {
		op.MatchedOperation.Symbol = cryptoCall.FunctionName
	}
	op.CryptoCall = buildGraphFragmentCryptoCall(cryptoCall)
}

func buildGraphFragmentCryptoCall(called *callGraphCalledFunction) *graphfrag.GraphFragmentCryptoCall {
	if called == nil {
		return nil
	}
	cc := &graphfrag.GraphFragmentCryptoCall{
		FunctionName:       called.FunctionName,
		CanonicalSignature: called.CanonicalSignature,
		ReturnType:         called.ReturnType,
		ParameterTypes:     append([]string(nil), called.ParameterTypes...),
		DisplaySymbol:      called.DisplaySymbol,
		Aliases:            cloneStringSlice(called.Aliases),
		Line:               called.Line,
		ParameterRoles:     toGraphFragmentParameterRoles(called.ParameterRoles),
	}
	for _, p := range called.Parameters {
		cc.Parameters = append(cc.Parameters, convertCallGraphParameterToFragment(p))
	}
	return cc
}

func toGraphFragmentParameterRoles(src []callGraphParameterRole) []graphfrag.GraphFragmentParameterRole {
	if len(src) == 0 {
		return nil
	}
	out := make([]graphfrag.GraphFragmentParameterRole, len(src))
	for i, p := range src {
		out[i] = graphfrag.GraphFragmentParameterRole{Index: p.Index, Name: p.Name, Role: p.Role}
		if p.Contributes != nil {
			out[i].Contributes = &graphfrag.GraphFragmentContribution{
				Property:         p.Contributes.Property,
				Derivation:       p.Contributes.Derivation,
				ArgumentProperty: p.Contributes.ArgumentProperty,
			}
		}
	}
	return out
}

// codeFindings drops config assets: a configuration entry has no call to annotate.
func codeFindings(findings []entities.Finding) []entities.Finding {
	out := make([]entities.Finding, 0, len(findings))
	for _, f := range findings {
		f.CryptographicAssets = slices.DeleteFunc(slices.Clone(f.CryptographicAssets), func(a entities.CryptographicAsset) bool {
			return a.Origin == entities.OriginConfig
		})
		if len(f.CryptographicAssets) > 0 {
			out = append(out, f)
		}
	}
	return out
}
