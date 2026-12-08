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

package engine

import (
	"cmp"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/rs/zerolog/log"
	"github.com/scanoss/reach/callgraph"
	"github.com/scanoss/reach/paramcondition"
	"github.com/scanoss/reach/purl"

	"github.com/scanoss/reach/cryptoreach/conditioned"

	"github.com/scanoss/crypto-finder/internal/dependency"
	"github.com/scanoss/crypto-finder/internal/entities"
	"github.com/scanoss/crypto-finder/internal/rules"
)

// SyntheticEntryPointRuleID labels findings produced by surfacing a library's
// public crypto API boundary (rather than by a call-site rule match), so the
// origin is auditable downstream. The call-graph export keys off this id to
// attach contract-derived supporting calls (the fluent lifecycle methods) to
// these synthetic terminals.
const (
	SyntheticEntryPointRuleID = "crypto-finder.api-entry-point"
	// RulePURLMetadataKey carries top-level rule metadata through the internal
	// conditioned-rule index without leaking it into generic finding metadata.
	RulePURLMetadataKey = "__crypto_finder_rule_purl"

	extYAML         = ".yaml"
	extYML          = ".yml"
	languageJava    = "java"
	ecosystemPython = "python"
	ecosystemRust   = "rust"
)

// SynthesizeRuleCryptoEntryPoints surfaces a library's public crypto API methods
// as crypto entry points when the LIBRARY ITSELF is being mined. It exists for
// "Type 2" fluent/builder/DSL libraries (e.g. Password4J HashBuilder.withBcrypt)
// whose crypto meaning lives on the API boundary rather than in a detectable
// primitive call inside their own source — so mining them yields no public-API
// entry points and a purl-keyed reachability query returns nothing actionable.
//
// The crypto semantic is NOT re-declared here. It is read from the ruleset's
// metadata.crypto (the single source of truth) via the rule's `api` field, which
// for these boundary rules is the fully-qualified method symbol. A synthetic
// finding is emitted ONLY when:
//
//	(1) a rule's metadata.crypto.api matches a method DEFINITION in the scanned
//	    call graph (true only when the library that owns the API is mined; a
//	    consumer scan has call sites, not definitions, and Type 1 short api names
//	    like "Cipher.getInstance" never match a scanned definition), and
//	(2) that method body has no already-detected crypto finding (Type 1 methods
//	    whose primitive call is detectable inside them are already covered and
//	    must not be double-counted).
//
// The ecosystem parameter controls the qualified-symbol gate: "python" accepts
// api symbols with >= 1 dot (e.g. bcrypt.hashpw, jwt.encode) while all other
// ecosystems require >= 2 dots (Java convention, e.g. com.foo.Bar.method). Pass
// "" to apply the default >= 2-dot gate.
//
// report is mutated in place; returns the number of findings added. FindingIDs
// are assigned by the caller's existing AssignFindingIDs pass. Production
// callers with dependency or project roots should use
// SynthesizeRuleCryptoEntryPointsForResult so declaration paths can be
// normalized safely; this lower-level form remains useful for isolated graphs.
func SynthesizeRuleCryptoEntryPoints(report *entities.InterimReport, graph *callgraph.CallGraph, rulePaths []string, ecosystem string) int {
	return synthesizeRuleCryptoEntryPoints(report, graph, rulePaths, ecosystem, nil)
}

func synthesizeRuleCryptoEntryPoints(
	report *entities.InterimReport,
	graph *callgraph.CallGraph,
	rulePaths []string,
	ecosystem string,
	result *DepScanResult,
) int {
	if report == nil || graph == nil || len(rulePaths) == 0 {
		return 0
	}

	apiCrypto := buildRuleCryptoByAPI(rulePaths, ecosystem)
	if len(apiCrypto) == 0 {
		return 0
	}

	declsByFQN, declsByClass := indexGraphDeclarations(graph)
	var nodeIdents *nodeMembers
	switch ecosystem {
	case ecosystemRust:
		declsByFQN = rustDeclarationsBySynthesisKey(graph)
	case ecosystemPython:
		addPythonPublicPathDeclarations(graph, declsByFQN, declsByClass)
	case ecosystemNode:
		if result != nil {
			nodeIdents = addNodeExportDeclarations(result.ProjectRoot, declsByFQN, graph)
			defer nodeIdents.shapes.Close()
		}
	}
	sortDeclsBySource(declsByFQN)
	sortDeclsBySource(declsByClass)
	fileIdx := indexReportFiles(report)
	added := synthesizeRuleCryptoAssets(report, fileIdx, apiCrypto, declsByFQN, declsByClass, ecosystem, nodeIdents, result)

	if added > 0 {
		log.Info().
			Int("count", added).
			Str("ecosystem", ecosystem).
			Msg("Surfaced library public crypto API methods as entry points (from rule metadata.crypto)")
	}
	return added
}

// SynthesizeRuleCryptoEntryPointsForResult applies rule-backed entry-point
// synthesis to the report carried by a dependency scan result. Synthesized
// locations are made relative to their owning project or dependency root, and
// dependency assets retain module, version, and package identity.
func SynthesizeRuleCryptoEntryPointsForResult(result *DepScanResult, rulePaths []string) int {
	if result == nil {
		return 0
	}
	return synthesizeRuleCryptoEntryPoints(result.Report, result.CallGraph, rulePaths, result.Ecosystem, result)
}

// indexGraphDeclarations indexes method definitions present in the scanned
// source by their base FQN and by owning class FQN. The class index lets a
// constructor api resolve even when the class declares no explicit constructor
// (the compiler-generated default has no <init> in the source AST).
func indexGraphDeclarations(
	graph *callgraph.CallGraph,
) (map[string][]*callgraph.FunctionDecl, map[string][]*callgraph.FunctionDecl) {
	declsByFQN := make(map[string][]*callgraph.FunctionDecl)
	declsByClass := make(map[string][]*callgraph.FunctionDecl)
	for _, fn := range graph.Functions {
		if fqn := baseFQN(functionFQN(fn.ID)); fqn != "" {
			declsByFQN[fqn] = append(declsByFQN[fqn], fn)
		}
		if class := classFQN(fn.ID); class != "" {
			declsByClass[class] = append(declsByClass[class], fn)
		}
	}
	return declsByFQN, declsByClass
}

// sortDeclsBySource orders each declaration list by where the declaration
// sits: file, line, column, then key. The lists are built from the graph's
// function map, whose iteration order changes from run to run; the synthetic
// assets of one api are appended in list order, and the implicit-constructor
// representative is the first lowest line, so both take this order instead.
func sortDeclsBySource(index map[string][]*callgraph.FunctionDecl) {
	for _, decls := range index {
		slices.SortFunc(decls, compareDeclSource)
	}
}

func compareDeclSource(a, b *callgraph.FunctionDecl) int {
	if c := strings.Compare(a.FilePath, b.FilePath); c != 0 {
		return c
	}
	if c := cmp.Compare(a.StartLine, b.StartLine); c != 0 {
		return c
	}
	if c := cmp.Compare(a.StartCol, b.StartCol); c != 0 {
		return c
	}
	return strings.Compare(a.ID.String(), b.ID.String())
}

// addPythonPublicPathDeclarations also indexes each Python declaration under
// the public paths `__init__.py` re-exports give its module-level name, so
// `jwt/api_jwt.py`'s `encode` meets a rule api written `jwt.encode`. A
// declaration is keyed by the module that defines it, while a rule names the
// path a consumer imports.
func addPythonPublicPathDeclarations(graph *callgraph.CallGraph, declsByFQN, declsByClass map[string][]*callgraph.FunctionDecl) {
	if len(graph.PythonPublicPaths) == 0 {
		return
	}
	publicByDeclared := make(map[string][]string, len(graph.PythonPublicPaths))
	for public, declared := range graph.PythonPublicPaths {
		publicByDeclared[declared] = append(publicByDeclared[declared], public)
	}
	for _, fn := range graph.Functions {
		if fn.ID.Package == "" {
			continue
		}
		if fn.ID.Type == "" {
			for _, public := range publicByDeclared[fn.ID.Package+"."+fn.ID.Name] {
				key := baseFQN(public)
				declsByFQN[key] = append(declsByFQN[key], fn)
			}
			continue
		}
		for _, public := range publicByDeclared[fn.ID.Package+"."+fn.ID.Type] {
			key := baseFQN(public + "." + fn.ID.Name)
			declsByFQN[key] = append(declsByFQN[key], fn)
			declsByClass[public] = append(declsByClass[public], fn)
		}
	}
}

// rustDeclarationsBySynthesisKey indexes Rust method definitions the way
// rustSynthesisKey spells a rule api. A declaration is keyed by its defining
// module ("rsa::pkcs1v15::signing_key.SigningKey.new") and by every public path
// a `pub use` gives its type ("rsa::pkcs1v15::SigningKey.new"), because a rule
// names the path a consumer imports.
func rustDeclarationsBySynthesisKey(graph *callgraph.CallGraph) map[string][]*callgraph.FunctionDecl {
	out := make(map[string][]*callgraph.FunctionDecl)
	for _, fn := range graph.Functions {
		if fn.Abstract {
			// A trait's required method has no body: it runs nothing, and the
			// impls that do are declarations of their own.
			continue
		}
		fqn := baseFQN(functionFQN(fn.ID))
		if fqn == "" {
			continue
		}
		out[rustSynthesisKey(fqn)] = append(out[rustSynthesisKey(fqn)], fn)
		if fn.ID.Package == "" || fn.ID.Type == "" {
			continue
		}
		method := fqn[strings.LastIndex(fqn, ".")+1:]
		for _, public := range graph.PublicTypePaths[fn.ID.Package+"::"+fn.ID.Type] {
			key := rustSynthesisKey(public + "." + method)
			out[key] = append(out[key], fn)
		}
	}
	return out
}

// rustSynthesisKey spells a Rust path with "." between every segment, so a rule
// api written "rsa.pkcs1v15.SigningKey.new" or "cmac::Cmac::new_from_slice"
// meets a declaration the call graph renders "rsa::pkcs1v15.SigningKey.new".
func rustSynthesisKey(path string) string {
	return strings.ReplaceAll(path, "::", ".")
}

func indexReportFiles(report *entities.InterimReport) map[string]int {
	fileIdx := make(map[string]int, len(report.Findings))
	for i := range report.Findings {
		finding := &report.Findings[i]
		if len(finding.CryptographicAssets) == 0 {
			fileIdx[syntheticFindingKey(finding.FilePath, nil)] = i
			continue
		}
		for j := range finding.CryptographicAssets {
			asset := &finding.CryptographicAssets[j]
			fileIdx[syntheticFindingKey(finding.FilePath, asset.DependencyInfo)] = i
		}
	}
	return fileIdx
}

func synthesizeRuleCryptoAssets(
	report *entities.InterimReport,
	fileIdx map[string]int,
	apiCrypto map[string][]map[string]string,
	declsByFQN map[string][]*callgraph.FunctionDecl,
	declsByClass map[string][]*callgraph.FunctionDecl,
	ecosystem string,
	nodeIdents *nodeMembers,
	result *DepScanResult,
) int {
	added := 0
	// Sorted, so the synthetic assets are appended in the same order on every run.
	for _, api := range slices.Sorted(maps.Keys(apiCrypto)) {
		metas := apiCrypto[api]
		decls := declsByFQN[api]
		if ecosystem == ecosystemRust {
			decls = declsByFQN[rustSynthesisKey(api)]
		}
		if ecosystem == ecosystemNode {
			if len(decls) == 0 {
				decls = nodeExportDecls(api, declsByFQN, nodeIdents)
			}
			decls = nodeIdents.anchor(api, decls)
		}
		added += synthesizeAPIAssets(report, fileIdx, api, metas, decls, declsByClass, result)
	}
	return added
}

func synthesizeAPIAssets(
	report *entities.InterimReport,
	fileIdx map[string]int,
	api string,
	metas []map[string]string,
	decls []*callgraph.FunctionDecl,
	declsByClass map[string][]*callgraph.FunctionDecl,
	result *DepScanResult,
) int {
	if len(decls) == 0 {
		return synthesizeImplicitCtorAsset(report, fileIdx, api, metas, declsByClass, result)
	}
	return synthesizeDeclaredAPIAssets(report, fileIdx, api, metas, decls, result)
}

func synthesizeImplicitCtorAsset(
	report *entities.InterimReport,
	fileIdx map[string]int,
	api string,
	metas []map[string]string,
	declsByClass map[string][]*callgraph.FunctionDecl,
	result *DepScanResult,
) int {
	// No source-declared method matches the api. A constructor api may still
	// belong to a scanned class with only an implicit default constructor.
	rep := implicitCtorRep(api, declsByClass)
	if rep == nil {
		return 0
	}
	added := 0
	for _, meta := range metas {
		if appendSyntheticRuleAsset(report, fileIdx, api, meta, rep, result) {
			added++
		}
	}
	return added
}

// synthesizeDeclaredAPIAssets appends one synthetic asset per crypto block in
// metas at each declaration in decls. The body findings are collected ONCE per
// declaration, before any of that declaration's blocks are appended: a later
// block (e.g. the decrypt half of a shared api) must be suppressed only by a
// REAL pre-existing finding in the method body, never by a synthetic sibling
// asset (e.g. the encrypt half) added moments earlier in this same loop.
func synthesizeDeclaredAPIAssets(
	report *entities.InterimReport,
	fileIdx map[string]int,
	api string,
	metas []map[string]string,
	decls []*callgraph.FunctionDecl,
	result *DepScanResult,
) int {
	added := 0
	for _, fn := range decls {
		bodyPURLs := terminalFindingPURLs(report, fn, result)
		for _, meta := range metas {
			if suppressedByBodyFinding(bodyPURLs, purl.Rule(meta[RulePURLMetadataKey])) {
				continue // Type 1: primitive already detected inside the method.
			}
			if appendSyntheticRuleAsset(report, fileIdx, api, meta, fn, result) {
				added++
			}
		}
	}
	return added
}

func appendSyntheticRuleAsset(
	report *entities.InterimReport,
	fileIdx map[string]int,
	api string,
	meta map[string]string,
	fn *callgraph.FunctionDecl,
	result *DepScanResult,
) bool {
	asset := buildSyntheticAssetFromRule(api, meta, fn)
	filePath, depInfo, ok := syntheticFindingLocation(result, fn.FilePath)
	if !ok {
		return false
	}
	if depInfo != nil {
		asset.Source = findingSourceDependency
		asset.PURL = ""
		asset.DependencyInfo = depInfo
	}
	return appendSyntheticAsset(report, fileIdx, filePath, languageForPath(fn.FilePath), asset)
}

// functionFQN renders a FunctionID as the dotted fully-qualified name used in a
// rule's metadata.crypto.api, e.g. "com.password4j.HashBuilder.withBcrypt".
func functionFQN(id callgraph.FunctionID) string {
	switch {
	case id.Type != "" && id.Package != "":
		return id.Package + "." + id.Type + "." + id.Name
	case id.Type != "":
		return id.Type + "." + id.Name
	case id.Package != "":
		return id.Package + "." + id.Name
	default:
		return id.Name
	}
}

// classFQN renders the owning class of a FunctionID as a dotted package.Type
// symbol (no method), e.g. "org.bouncycastle.crypto.engines.RSAEngine". Empty
// when the function has no owning type (e.g. a package-level function).
func classFQN(id callgraph.FunctionID) string {
	switch {
	case id.Package != "" && id.Type != "":
		return id.Package + "." + id.Type
	case id.Type != "":
		return id.Type
	default:
		return ""
	}
}

// implicitCtorRep resolves a constructor api ("package.Type.<init>") to a
// representative declaration of its owning class when the class is scanned but
// declares no explicit constructor (only a compiler-generated default exists,
// absent from the source AST). It returns nil for non-constructor apis or
// classes not present in the scan. The representative is the class member with
// the lowest start line, giving a stable, auditable location near the class top.
func implicitCtorRep(api string, declsByClass map[string][]*callgraph.FunctionDecl) *callgraph.FunctionDecl {
	const ctorSuffix = ".<init>"
	if !strings.HasSuffix(api, ctorSuffix) {
		return nil
	}
	decls := declsByClass[strings.TrimSuffix(api, ctorSuffix)]
	if len(decls) == 0 {
		return nil
	}
	rep := decls[0]
	for _, d := range decls[1:] {
		if d.StartLine > 0 && (rep.StartLine <= 0 || d.StartLine < rep.StartLine) {
			rep = d
		}
	}
	return rep
}

// baseFQN strips the arity/overload decoration ("#0", "#1$String", …) from a
// function FQN, leaving the bare package.Type.method symbol.
func baseFQN(fqn string) string {
	if i := strings.IndexByte(fqn, '#'); i >= 0 {
		return fqn[:i]
	}
	return fqn
}

// terminalFindingPURLs returns the rule purl of each non-supporting crypto
// asset already inside fn ("" when the rule has none). CSPRNG salt generation
// is supporting evidence and must not suppress a synthesized KDF/hash API
// boundary.
//
// A finding is in fn's file only when it names the same file of the same
// artifact: the key a synthetic asset at fn would be filed under.
func terminalFindingPURLs(report *entities.InterimReport, fn *callgraph.FunctionDecl, result *DepScanResult) []string {
	filePath, depInfo, ok := syntheticFindingLocation(result, fn.FilePath)
	if !ok {
		return nil
	}
	fnKey := syntheticFindingKey(filePath, depInfo)
	var purls []string
	for i := range report.Findings {
		for j := range report.Findings[i].CryptographicAssets {
			a := &report.Findings[i].CryptographicAssets[j]
			if syntheticFindingKey(report.Findings[i].FilePath, a.DependencyInfo) != fnKey {
				continue
			}
			// A synthetic sibling never suppresses: Node APIs of one export share its line.
			if a.StartLine >= fn.StartLine && a.StartLine <= fn.EndLine && syntheticSuppressingAsset(a) && !isSyntheticEntryPointAsset(a) {
				purls = append(purls, a.PURL)
			}
		}
	}
	return purls
}

// suppressedByBodyFinding reports whether a body finding already covers a rule
// block. A finding from another library's rule (e.g. pyca key loading inside an
// aws-encryption-sdk constructor) does not describe the boundary, so it only
// suppresses when either purl is unknown or both name the same library.
func suppressedByBodyFinding(bodyPURLs []string, rulePURL string) bool {
	for _, p := range bodyPURLs {
		if p == "" || rulePURL == "" || p == rulePURL {
			return true
		}
	}
	return false
}

func syntheticSuppressingAsset(a *entities.CryptographicAsset) bool {
	return a.Metadata["algorithmPrimitive"] != "drbg"
}

// buildSyntheticAssetFromRule constructs a CryptographicAsset at the API method's
// own declaration site, copying the rule's crypto metadata verbatim so the output
// is byte-for-byte what a call-site match of the same rule would have produced.
// Match is the bare dotted FQN (no parentheses) so the export's matched-operation
// classifier treats it as a type_usage and preserves this symbol.
func buildSyntheticAssetFromRule(api string, meta map[string]string, fn *callgraph.FunctionDecl) entities.CryptographicAsset {
	md := make(map[string]string, len(meta)+2)
	for k, v := range meta {
		md[k] = v
	}
	rulePURL := purl.Rule(md[RulePURLMetadataKey])
	delete(md, RulePURLMetadataKey)
	md["api"] = api
	if md["assetType"] == "" {
		md["assetType"] = "algorithm"
	}
	// Metadata parity with call-site matches: the semgrep transformer backfills
	// cryptoFunction from operation (extractCryptoMetadata), and DCA rules carry
	// only `operation`. Mirror that here or mined entry points lack the field.
	if md["cryptoFunction"] == "" && md["operation"] != "" {
		md["cryptoFunction"] = md["operation"]
	}

	var conditions []paramcondition.Condition
	if raw := md["parameterCondition"]; raw != "" {
		if conds, err := paramcondition.ParseAll(raw); err == nil {
			conditions = conds
		} else {
			log.Debug().Err(err).Str("raw", raw).Str("api", api).Msg("parameterCondition parse skipped (should have failed at rule-load)")
		}
	}

	line := fn.StartLine
	if line <= 0 {
		line = 1
	}
	return entities.CryptographicAsset{
		StartLine: line,
		EndLine:   line,
		Match:     api,
		Rules: []entities.RuleInfo{{
			ID:       SyntheticEntryPointRuleID,
			Message:  "Crypto entry point (library public API boundary): " + api,
			Severity: "INFO",
		}},
		Status:              "pending",
		Metadata:            md,
		PURL:                rulePURL,
		ParameterConditions: conditions,
		Source:              "direct",
	}
}

func syntheticFindingLocation(result *DepScanResult, actualPath string) (string, *entities.DependencyInfo, bool) {
	if result == nil {
		return actualPath, nil, true
	}

	cleanPath := filepath.Clean(actualPath)
	matchedDepIndex := -1
	matchedDepRootLen := -1
	matchedRelativePath := ""
	for i := range result.Dependencies {
		dep := &result.Dependencies[i]
		rel, ok := pathRelativeToRoot(dep.Dir, cleanPath)
		rootLen := len(filepath.Clean(dep.Dir))
		if !ok || rootLen <= matchedDepRootLen || !dependency.ListsFile(dep.Files, cleanPath) {
			continue
		}
		matchedDepIndex = i
		matchedDepRootLen = rootLen
		matchedRelativePath = rel
	}
	if matchedDepIndex >= 0 {
		dep := &result.Dependencies[matchedDepIndex]
		return filepath.ToSlash(matchedRelativePath), &entities.DependencyInfo{
			Module:  dep.Module,
			Version: dep.Version,
			PURL:    purl.Dependency(result.Ecosystem, dep.Module, dep.Version),
		}, true
	}
	if rel, ok := pathRelativeToRoot(result.ProjectRoot, cleanPath); ok {
		return filepath.ToSlash(rel), nil, true
	}
	if !filepath.IsAbs(cleanPath) {
		return filepath.ToSlash(cleanPath), nil, true
	}
	return "", nil, false
}

func pathRelativeToRoot(root, path string) (string, bool) {
	if root == "" {
		return "", false
	}
	rel, err := filepath.Rel(filepath.Clean(root), path)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", false
	}
	return rel, true
}

func syntheticFindingKey(filePath string, depInfo *entities.DependencyInfo) string {
	subject := findingSourceDirect
	if depInfo != nil && depInfo.Module != "" {
		subject = depInfo.Module + "@" + depInfo.Version
	}
	return subject + "\x00" + filepath.ToSlash(filePath)
}

// appendSyntheticAsset adds asset to the Finding for filePath (creating one if
// needed), skipping exact duplicates. Two assets are considered duplicates only
// when they sit at the same line AND carry identical metadata in full (not just
// the same api) -- this lets two rules sharing one api (e.g. AESEngine.init as
// both encrypt and decrypt) coexist as distinct assets at the same declaration
// site, while still deduping a truly identical block synthesized twice. Returns
// true when an asset was added.
func appendSyntheticAsset(
	report *entities.InterimReport,
	fileIdx map[string]int,
	filePath, language string,
	asset entities.CryptographicAsset,
) bool {
	key := syntheticFindingKey(filePath, asset.DependencyInfo)
	if idx, ok := fileIdx[key]; ok {
		for i := range report.Findings[idx].CryptographicAssets {
			existing := &report.Findings[idx].CryptographicAssets[i]
			if existing.StartLine == asset.StartLine && maps.Equal(existing.Metadata, asset.Metadata) {
				return false
			}
		}
		report.Findings[idx].CryptographicAssets = append(report.Findings[idx].CryptographicAssets, asset)
		return true
	}
	report.Findings = append(report.Findings, entities.Finding{
		FilePath:            filePath,
		Language:            language,
		CryptographicAssets: []entities.CryptographicAsset{asset},
	})
	fileIdx[key] = len(report.Findings) - 1
	return true
}

// ── rule metadata.crypto extraction ────────────────────────────────────────

// ruleFileCryptoYAML captures conditioned metadata plus the structural patterns
// needed to identify the terminal call independently of informational api metadata.
// ruleCryptoDocuments shares one YAML parse per rule file between the
// entry-point synthesis and the conditioned-findings catalog, which decode the
// same view of the same ruleset back to back.
var ruleCryptoDocuments = rules.NewDocuments(new(ruleFileCryptoYAML))

type ruleFileCryptoYAML struct {
	Rules []ruleCryptoYAML `yaml:"rules"`
}

type ruleCryptoYAML struct {
	ID             string            `yaml:"id"`
	Languages      []string          `yaml:"languages"`
	Message        string            `yaml:"message"`
	Severity       string            `yaml:"severity"`
	Pattern        string            `yaml:"pattern"`
	Patterns       []rulePatternYAML `yaml:"patterns"`
	PatternEither  []rulePatternYAML `yaml:"pattern-either"`
	PatternSources []rulePatternYAML `yaml:"pattern-sources"`
	PatternSinks   []rulePatternYAML `yaml:"pattern-sinks"`
	Metadata       struct {
		PURL   string         `yaml:"purl"`
		Crypto map[string]any `yaml:"crypto"`
	} `yaml:"metadata"`
}

// rulePatternYAML is one semgrep pattern operator. Only the operators that
// name a match or constrain a metavariable are decoded; pattern-inside and the
// pattern-not family have no field, so they never contribute catalog keys.
type rulePatternYAML struct {
	Pattern             string                       `yaml:"pattern"`
	PatternEither       []rulePatternYAML            `yaml:"pattern-either"`
	Patterns            []rulePatternYAML            `yaml:"patterns"`
	MetavariableRegex   *ruleMetavariableRegexYAML   `yaml:"metavariable-regex"`
	MetavariablePattern *ruleMetavariablePatternYAML `yaml:"metavariable-pattern"`
}

type ruleMetavariableRegexYAML struct {
	Metavariable string `yaml:"metavariable"`
	Regex        string `yaml:"regex"`
}

type ruleMetavariablePatternYAML struct {
	Metavariable  string            `yaml:"metavariable"`
	Pattern       string            `yaml:"pattern"`
	PatternEither []rulePatternYAML `yaml:"pattern-either"`
}

// RuleCryptoMetadata is the rule-owned semantic payload used when a generic
// source anchor must be specialized after callgraph selector resolution.
type RuleCryptoMetadata struct {
	Rule                entities.RuleInfo
	Metadata            map[string]string
	ParameterConditions []paramcondition.Condition
	CaptureNames        []string
	// CaptureBinders are the rule's own metavariable-regex patterns that carry
	// named groups. Applied to a resolved value they bind the metadata
	// placeholders ($family, $mode, ...) the way the native match would, instead
	// of inferring the names from the position of the condition's groups.
	CaptureBinders []*regexp.Regexp
	// Languages are the rule's semgrep languages. Call-site specialization
	// applies a rule only to calls in an ecosystem it targets.
	Languages []string
	// Arities are the argument counts the calls of the rule's patterns take
	// ("2", "1+"), nil when unknown. A call passing another count is not one
	// the rule matches (ArityAdmits): `Mac.getInstance(alg, "BC")` names a
	// provider that `Mac.getInstance(alg)` does not.
	Arities []string
}

// ConditionedRules is the conditioned-rule catalog of the rules at rulePaths
// that target ecosystem, in the form reach/cryptoreach/conditioned sends it: one rule per id
// and metadata, with every symbol it is indexed under.
func ConditionedRules(rulePaths []string, ecosystem string) []conditioned.Rule {
	byAPI := LoadRuleCryptoMetadata(rulePaths)
	var out []conditioned.Rule
	index := make(map[string]int)
	for _, api := range slices.Sorted(maps.Keys(byAPI)) {
		for i := range byAPI[api] {
			rule := &byAPI[api][i]
			if !RuleTargetsEcosystem(rule.Languages, ecosystem) {
				continue
			}
			key := rule.Rule.ID + "\x00" + canonicalMetadata(rule.Metadata)
			if at, seen := index[key]; seen {
				out[at].Symbols = append(out[at].Symbols, api)
				continue
			}
			metadata := maps.Clone(rule.Metadata)
			rulePURL := metadata[RulePURLMetadataKey]
			delete(metadata, RulePURLMetadataKey)
			binders := make([]string, len(rule.CaptureBinders))
			for j, re := range rule.CaptureBinders {
				binders[j] = re.String()
			}
			index[key] = len(out)
			out = append(out, conditioned.Rule{
				ID: rule.Rule.ID, Message: rule.Rule.Message, Severity: rule.Rule.Severity,
				Symbols: []string{api}, Metadata: metadata, PURL: rulePURL,
				CaptureNames: rule.CaptureNames, CaptureBinders: binders,
			})
		}
	}
	return out
}

// LoadRuleCryptoMetadata indexes conditioned crypto rules by terminal symbols
// parsed from their sink/direct patterns. Call-site specialization resolves
// those structural symbols against the selected terminal call; metadata.api is
// copied to output but never participates in routing.
func LoadRuleCryptoMetadata(rulePaths []string) map[string][]RuleCryptoMetadata {
	out := make(map[string][]RuleCryptoMetadata)
	for _, path := range rulePaths {
		for _, file := range expandRuleFiles(path) {
			loadRuleCryptoMetadataFile(out, file)
		}
	}
	return out
}

func loadRuleCryptoMetadataFile(out map[string][]RuleCryptoMetadata, file string) {
	if rules.IsCardsFile(file) {
		found, conditionedRules := cardsRuleCrypto(file)
		for i := range found {
			appendCardsRuleCryptoMetadata(out, &found[i], conditionedRules[i])
		}
		return
	}
	data, err := readRuleFile(file)
	if err != nil {
		return
	}
	var rf ruleFileCryptoYAML
	if ruleCryptoDocuments.Decode(file, data, &rf) != nil {
		return
	}
	for i := range rf.Rules {
		appendRuleCryptoMetadata(out, &rf.Rules[i])
	}
}

func appendRuleCryptoMetadata(out map[string][]RuleCryptoMetadata, rule *ruleCryptoYAML) {
	entrypoints := ruleCryptoEntrypoints(rule)
	if len(entrypoints) == 0 {
		return
	}
	metadata := stringifyCryptoBlock(rule.Metadata.Crypto)
	metadata[RulePURLMetadataKey] = purl.Rule(rule.Metadata.PURL)
	conditions, err := paramcondition.ParseAll(metadata["parameterCondition"])
	if err != nil || len(conditions) == 0 {
		return
	}
	candidate := RuleCryptoMetadata{
		Rule:     entities.RuleInfo{ID: rule.ID, Message: rule.Message, Severity: strings.ToUpper(rule.Severity)},
		Metadata: metadata, ParameterConditions: conditions, CaptureNames: ruleCaptureNames(rule.PatternSources),
		CaptureBinders: ruleCaptureBinders(rule.PatternSources),
		Languages:      rule.Languages,
		Arities:        ruleCryptoArities(rule),
	}
	addRuleCryptoCandidate(out, entrypoints, candidate)
}

// addRuleCryptoCandidate indexes candidate under each of its entry points,
// once per rule id and metadata.
func addRuleCryptoCandidate(out map[string][]RuleCryptoMetadata, entrypoints []string, candidate RuleCryptoMetadata) {
	for _, entrypoint := range entrypoints {
		duplicate := false
		for i := range out[entrypoint] {
			if existing := &out[entrypoint][i]; existing.Rule.ID == candidate.Rule.ID && maps.Equal(existing.Metadata, candidate.Metadata) {
				duplicate = true
				break
			}
		}
		if !duplicate {
			out[entrypoint] = append(out[entrypoint], candidate)
		}
	}
}

func ruleCaptureNames(sources []rulePatternYAML) []string {
	var names []string
	seen := make(map[string]struct{})
	for _, source := range sources {
		for _, pattern := range source.Patterns {
			if pattern.MetavariableRegex == nil {
				continue
			}
			re, err := regexp.Compile(pattern.MetavariableRegex.Regex)
			if err != nil {
				continue
			}
			for _, name := range re.SubexpNames() {
				if name == "" {
					continue
				}
				if _, ok := seen[name]; ok {
					continue
				}
				seen[name] = struct{}{}
				names = append(names, name)
			}
		}
	}
	return names
}

// ruleCaptureBinders returns the metavariable-regex patterns of sources that
// declare at least one named group. Each is compiled start-anchored, the way
// semgrep applies metavariable-regex: it must match from the first character of
// the value, but need not reach the last unless the rule's regex says so with $.
func ruleCaptureBinders(sources []rulePatternYAML) []*regexp.Regexp {
	var binders []*regexp.Regexp
	for _, source := range sources {
		for _, pattern := range source.Patterns {
			if pattern.MetavariableRegex == nil {
				continue
			}
			re, err := regexp.Compile(pattern.MetavariableRegex.Regex)
			if err != nil {
				continue
			}
			anchored, err := regexp.Compile(`^(?:` + pattern.MetavariableRegex.Regex + `)`)
			if err != nil {
				continue
			}
			for _, name := range re.SubexpNames() {
				if name != "" {
					binders = append(binders, anchored)
					break
				}
			}
		}
	}
	return binders
}

// buildRuleCryptoByAPI walks the ruleset (files and/or directories) and indexes
// every rule's metadata.crypto block by its `api` value, but only when `api`
// looks like a fully-qualified method (the boundary-rule convention: a dotted
// symbol). The ecosystem parameter is forwarded to the qualified-symbol gate so
// Python's 1-dot module-level functions are accepted. The returned map carries
// each distinct crypto block stringified verbatim (in file-walk order) so the
// synthetic finding metadata is identical to a call-site match. Multiple rules
// legitimately share one api with different semantics (e.g. AESEngine.init as
// both encrypt and decrypt) -- both blocks are kept, one per operation. An
// identical block (full map equality) discovered again for the same api is
// deduped, since that only means the same rule was found in multiple files. The
// rule remains the single source of truth for the crypto semantics.
func buildRuleCryptoByAPI(rulePaths []string, ecosystem string) map[string][]map[string]string {
	out := make(map[string][]map[string]string)
	for _, p := range rulePaths {
		for _, file := range expandRuleFiles(p) {
			addRuleCryptoFile(out, file, ecosystem)
		}
	}
	return out
}

func addRuleCryptoFile(out map[string][]map[string]string, file, ecosystem string) {
	var rf ruleFileCryptoYAML
	if rules.IsCardsFile(file) {
		rf.Rules, _ = cardsRuleCrypto(file)
	} else {
		data, err := readRuleFile(file)
		if err != nil {
			return
		}
		if ruleCryptoDocuments.Decode(file, data, &rf) != nil {
			return
		}
	}

	for i := range rf.Rules {
		if !RuleTargetsEcosystem(rf.Rules[i].Languages, ecosystem) {
			continue
		}
		addRuleCrypto(out, rf.Rules[i].Metadata.Crypto, rf.Rules[i].Metadata.PURL, ecosystem)
	}
}

func addRuleCrypto(out map[string][]map[string]string, crypto map[string]any, rulePURL, ecosystem string) {
	api, ok := cryptoAPI(crypto, ecosystem)
	if !ok {
		return
	}
	meta := stringifyCryptoBlock(crypto)
	meta[RulePURLMetadataKey] = purl.Rule(rulePURL)
	removeUnresolvedMetadataVariables(meta)
	for _, existing := range out[api] {
		if maps.Equal(existing, meta) {
			return // identical block already indexed for this api; skip.
		}
	}
	out[api] = append(out[api], meta)
}

func cryptoAPI(crypto map[string]any, ecosystem string) (string, bool) {
	if len(crypto) == 0 {
		return "", false
	}
	api, ok := crypto["api"].(string)
	api = strings.TrimSpace(api)
	if !ok || api == "" {
		return "", false
	}
	if !isQualifiedMethodSymbol(api, ecosystem) {
		return "", false
	}
	return api, true
}

// isQualifiedMethodSymbol reports whether s is a dotted symbol that qualifies as
// a boundary-rule api entry point for the given ecosystem.
//
// For Python (ecosystem == "python"): requires exactly >= 1 dot — module-level
// functions like bcrypt.hashpw and jwt.encode are valid public-API entry points.
// Zero-dot bare names (e.g. "hashpw") and symbols containing spaces, parentheses,
// slashes, or quotes are always rejected.
//
// For all other ecosystems (Java and the default): requires >= 2 dots so that
// short JCA-style names like "Cipher.getInstance" (Type 1) are excluded while
// deep Java FQNs like "com.password4j.HashBuilder.withBcrypt" qualify.
func isQualifiedMethodSymbol(s, ecosystem string) bool {
	if s == "" || strings.ContainsAny(s, " ()\"") || (ecosystem != ecosystemNode && strings.Contains(s, "/")) {
		return false
	}
	minDots := 2
	switch ecosystem {
	case ecosystemPython, ecosystemNode:
		minDots = 1
	case ecosystemRust:
		// "cmac::Cmac::new_from_slice" is as qualified as "cmac.Cmac.new_from_slice".
		s = rustSynthesisKey(s)
	}
	return strings.Count(s, ".") >= minDots
}

// stringifyCryptoBlock renders a metadata.crypto block as map[string]string,
// matching how detection-rule metadata lands in finding metadata.
func stringifyCryptoBlock(crypto map[string]any) map[string]string {
	md := make(map[string]string, len(crypto))
	for k, v := range crypto {
		if v == nil {
			continue
		}
		md[k] = fmt.Sprintf("%v", v)
	}
	return md
}

// removeUnresolvedMetadataVariables drops metadata fields that template a
// Semgrep metavariable ($family, $curve) a mined definition cannot bind.
// parameterCondition is a predicate, not a template: its `$` is a regex anchor
// (param[0]:type~=^...AESEngine$) or a literal ("$y$"), and dropping it left the
// entry point unconditioned, so every route to the API counted for every
// variant (AES-CBC and Serpent-CBC alike).
func removeUnresolvedMetadataVariables(meta map[string]string) {
	for k, v := range meta {
		if k == "parameterCondition" {
			continue
		}
		if strings.Contains(v, "$") {
			delete(meta, k)
		}
	}
	// A boundary rule often templates algorithmName from a caller-supplied
	// metavariable (e.g. "ECDSA-$curve", "Keccak-$variant", "Argon2$variant").
	// That value is unbound when the library's own method DEFINITION is mined —
	// the argument is unknowable at the definition site — so the field above is
	// deleted. Fall back to the family so the synthesized entry point carries a
	// truthful name (ECDSA, Keccak, ...) instead of none. The specific variant
	// is recovered separately at real call sites via taint (resolveMetavars).
	if meta["algorithmName"] == "" {
		if fam := meta["algorithmFamily"]; fam != "" {
			meta["algorithmName"] = fam
		}
	}
}

// readRuleFile reads a rule file. Rule paths come from the trusted ruleset
// manager.
func readRuleFile(file string) ([]byte, error) {
	return os.ReadFile(file) // #nosec G304 -- a rule file of the ruleset the user named.
}

// expandRuleFiles returns the rule files for a path that may be a file or a
// directory: its YAML rule files or, for a ruleset of card files only, its
// card files.
func expandRuleFiles(path string) []string {
	info, err := os.Stat(path)
	if err != nil {
		return nil
	}
	if !info.IsDir() {
		return []string{path}
	}
	var files []string
	if err := filepath.WalkDir(path, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil //nolint:nilerr // skip unreadable entries, keep walking
		}
		if ext := strings.ToLower(filepath.Ext(p)); ext == extYAML || ext == extYML {
			files = append(files, p)
		}
		return nil
	}); err != nil {
		log.Debug().Err(err).Str("path", path).Msg("failed to walk rule directory")
	}
	if len(files) == 0 {
		return rules.CardFilesUnder(path)
	}
	return files
}

// languageForPath maps a source file extension to the report Language tag.
func languageForPath(path string) string {
	switch strings.ToLower(filepath.Ext(path)) {
	case "." + languageJava:
		return languageJava
	case ".go":
		return "go"
	case ".py", ".pyi":
		return ecosystemPython
	case ".rs":
		return "rust"
	case ".js", ".mjs", ".cjs":
		return "javascript"
	case ".ts", ".mts", ".cts":
		return "typescript"
	case ".c", ".h":
		return "c"
	case ".cs":
		return "csharp"
	default:
		return ""
	}
}

// MarkSyntheticVariants gives each variant of a synthesized entry point its
// own identity. One library API can carry several metadata blocks at the same
// declaration: the base algorithm, and variants specialized by an argument type
// (parameterCondition) or by a different algorithm name or hash function. They
// share a file, a line and a rule id, so finding_id and occurrence_key would
// merge them. The base block, the one with the fewest metadata keys, keeps the
// identity it always had; every other block hashes its algorithmName,
// algorithmHashFunction and parameterCondition into ConditionedValue, which
// both identities already include. Blocks that share those three fields hash
// their whole metadata instead.
//
// It reads only data that survives a JSON round trip and is idempotent, so a
// report read back from disk gets the same identities as the scan that wrote it.
func MarkSyntheticVariants(report *entities.InterimReport) {
	if report == nil {
		return
	}
	type siteKey struct {
		module, version string
		line            int
		api             string
	}
	for i := range report.Findings {
		sites := make(map[siteKey][]*entities.CryptographicAsset)
		var order []siteKey
		for j := range report.Findings[i].CryptographicAssets {
			asset := &report.Findings[i].CryptographicAssets[j]
			if !isSyntheticEntryPointAsset(asset) {
				continue
			}
			key := siteKey{line: asset.StartLine, api: asset.Metadata["api"]}
			if asset.DependencyInfo != nil {
				key.module, key.version = asset.DependencyInfo.Module, asset.DependencyInfo.Version
			}
			if _, seen := sites[key]; !seen {
				order = append(order, key)
			}
			sites[key] = append(sites[key], asset)
		}
		for _, key := range order {
			markSiteVariants(sites[key])
		}
		markSharedLineAPIs(report.Findings[i].CryptographicAssets)
	}
}

// markSharedLineAPIs gives synthetic assets of different apis on one line
// distinct identities. Node anchors every api of an export on the export's
// line; a Java or Python api has its own method and line, so its id is kept.
func markSharedLineAPIs(assets []entities.CryptographicAsset) {
	type lineKey struct {
		module, version string
		line            int
	}
	apis := make(map[lineKey]map[string]bool)
	keyOf := func(a *entities.CryptographicAsset) lineKey {
		k := lineKey{line: a.StartLine}
		if a.DependencyInfo != nil {
			k.module, k.version = a.DependencyInfo.Module, a.DependencyInfo.Version
		}
		return k
	}
	for j := range assets {
		if a := &assets[j]; isSyntheticEntryPointAsset(a) {
			if apis[keyOf(a)] == nil {
				apis[keyOf(a)] = make(map[string]bool)
			}
			apis[keyOf(a)][a.Metadata["api"]] = true
		}
	}
	for j := range assets {
		a := &assets[j]
		if !isSyntheticEntryPointAsset(a) || len(apis[keyOf(a)]) < 2 {
			continue
		}
		tag := "api:" + a.Metadata["api"]
		switch {
		case a.ConditionedValue == tag || strings.HasPrefix(a.ConditionedValue, tag+"|"):
			// Already marked: ids are assigned more than once per scan.
		case a.ConditionedValue == "":
			a.ConditionedValue = tag
		default:
			a.ConditionedValue = tag + "|" + a.ConditionedValue
		}
	}
}

func markSiteVariants(assets []*entities.CryptographicAsset) {
	if len(assets) < 2 {
		return
	}
	canon := make([]string, len(assets))
	base := 0
	for i, asset := range assets {
		canon[i] = canonicalMetadata(asset.Metadata)
		if len(asset.Metadata) < len(assets[base].Metadata) ||
			(len(asset.Metadata) == len(assets[base].Metadata) && canon[i] < canon[base]) {
			base = i
		}
	}
	// The base is the block with the fewest metadata keys, which is the
	// unspecialized one. When every block carries a parameterCondition or a
	// variant field there is no unspecialized block; the smallest one still
	// keeps the plain identity and every other block gets a variant value, so
	// ids stay distinct.
	narrow := make([]string, len(assets))
	count := make(map[string]int)
	for i, asset := range assets {
		if i == base {
			continue
		}
		narrow[i] = narrowVariantValue(asset.Metadata)
		count[narrow[i]]++
	}
	for i, asset := range assets {
		switch {
		case i == base:
		case count[narrow[i]] == 1:
			asset.ConditionedValue = narrow[i]
		default:
			// Two blocks share the narrow key: fall back to everything the
			// block carries so their ids never collide.
			asset.ConditionedValue = "variant-full:" + canon[i]
		}
	}
}

// narrowVariantValue is the identity of a variant: the fields that tell the
// variants of one API apart in the knowledge base. A knowledge-base edit to any
// other field of a variant leaves its ids unchanged.
func narrowVariantValue(md map[string]string) string {
	return "variant:algorithmName=" + md["algorithmName"] +
		";algorithmHashFunction=" + md["algorithmHashFunction"] +
		";parameterCondition=" + md["parameterCondition"]
}

func canonicalMetadata(md map[string]string) string {
	keys := make([]string, 0, len(md))
	for k := range md {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		b.WriteString(k + "=" + md[k] + ";")
	}
	return b.String()
}

func isSyntheticEntryPointAsset(asset *entities.CryptographicAsset) bool {
	for _, r := range asset.Rules {
		if r.ID == SyntheticEntryPointRuleID {
			return true
		}
	}
	return false
}
