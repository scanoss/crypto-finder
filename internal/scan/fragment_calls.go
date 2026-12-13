// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: GPL-2.0-only

package scan

import (
	"path/filepath"
	"strings"
	"unicode"

	"github.com/scanoss/reach/callgraph"
	"github.com/scanoss/reach/graphfrag"
)

// callgraphRawSources restores provenance projected onto a stored fragment,
// with file paths rooted at root.
func callgraphRawSources(root string, nodes []graphfrag.GraphFragmentRawSource) []callgraph.SourceNode {
	if nodes == nil {
		return nil
	}
	out := make([]callgraph.SourceNode, len(nodes))
	for i := range nodes {
		raw := &nodes[i]
		node := callgraph.SourceNode{
			Type: raw.Type, Name: raw.Name, DeclaredType: raw.DeclaredType, Value: raw.Value,
			ParameterIndex: raw.ParameterIndex, SourceNodes: callgraphRawSources(root, raw.SourceNodes),
			MayValues: raw.MayValues, MayValuesExhaustive: raw.MayValuesExhaustive,
		}
		if raw.CallTarget != "" {
			if target, err := callgraph.ParseFunctionID(raw.CallTarget); err == nil {
				node.CallTarget = &target
			}
		}
		if raw.Location != nil {
			node.Location = &callgraph.SourceLocation{Line: raw.Location.Line, Column: raw.Location.Col}
			if raw.Location.FilePath != "" {
				node.Location.FilePath = filepath.Join(root, filepath.FromSlash(raw.Location.FilePath))
			}
		}
		if raw.ReturnValue || raw.CallArgument || raw.Guard != nil {
			node.Flow = &callgraph.SourceFlow{ReturnValue: raw.ReturnValue, CallArgument: raw.CallArgument}
			if g := raw.Guard; g != nil {
				node.Flow.Guard = &callgraph.SourceGuard{ParameterIndex: g.ParameterIndex, Value: g.Value, Default: g.Default}
			}
		}
		out[i] = node
	}
	return out
}

func callgraphArgumentSources(root string, sources [][]graphfrag.GraphFragmentRawSource) [][]callgraph.SourceNode {
	if sources == nil {
		return nil
	}
	out := make([][]callgraph.SourceNode, len(sources))
	for i := range sources {
		out[i] = callgraphRawSources(root, sources[i])
	}
	return out
}

// callgraphExternalSignatures restores the external signatures stored in a
// fragment.
func callgraphExternalSignatures(signatures map[string][]graphfrag.GraphFragmentExternalSignature) map[string][]callgraph.ExternalMethodSignature {
	if len(signatures) == 0 {
		return nil
	}
	out := make(map[string][]callgraph.ExternalMethodSignature, len(signatures))
	for key, list := range signatures {
		restored := make([]callgraph.ExternalMethodSignature, len(list))
		for i := range list {
			restored[i] = callgraph.ExternalMethodSignature{ParameterTypes: list[i].ParameterTypes, ReturnType: list[i].ReturnType}
		}
		out[key] = restored
	}
	return out
}

// restoreCCallLinkage gives each call of a C graph rebuilt from its fragment
// the linkage the C parser gave its callee.
func restoreCCallLinkage(graph *callgraph.CallGraph) {
	for _, decl := range graph.Functions {
		file := filepath.Base(decl.FilePath)
		for i := range decl.Calls {
			call := &decl.Calls[i]
			if !cIdentifier(call.Raw) {
				continue
			}
			call.Callee.Linkage = callgraph.LinkageExternal
			if call.Callee.Package == file || strings.HasSuffix(call.Callee.Package, "/"+file) {
				call.Callee.Linkage = callgraph.LinkageInternal
			}
		}
	}
}

// cIdentifier reports text that is a C identifier.
func cIdentifier(text string) bool {
	for i, r := range text {
		if r != '_' && !unicode.IsLetter(r) && (i == 0 || !unicode.IsDigit(r)) {
			return false
		}
	}
	return text != ""
}

// restoreCPPCallLinkage marks internal each call and return source of a C++
// graph rebuilt from its fragment whose callee is a member of a type the
// project declares, or a method the project defines.
func restoreCPPCallLinkage(graph *callgraph.CallGraph) {
	types := make(map[string]bool)
	methods := make(map[string]bool)
	for _, decl := range graph.Functions {
		if decl.ID.Type == "" {
			continue
		}
		types[decl.ID.Type] = true
		methods[decl.ID.Type+"."+callgraph.BaseFunctionName(decl.ID.Name)] = true
	}
	mark := func(target *callgraph.FunctionID) {
		if target == nil || target.Type == "" {
			return
		}
		name := callgraph.BaseFunctionName(target.Name)
		if types[target.Type] || types[target.Type+"::"+name] || methods[target.Type+"."+name] {
			target.Linkage = callgraph.LinkageInternal
		}
	}
	for _, decl := range graph.Functions {
		for i := range decl.Calls {
			mark(&decl.Calls[i].Callee)
		}
		for i := range decl.ReturnSources {
			mark(decl.ReturnSources[i].CallTarget)
		}
	}
}
