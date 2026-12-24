package scan

import (
	"maps"
	"slices"

	"github.com/rs/zerolog/log"

	"github.com/scanoss/reach/callgraph"
	"github.com/scanoss/reach/cpreproc"

	"github.com/scanoss/crypto-finder/internal/engine"
)

// linkNativeGraph returns result with its C or C++ calls linked across
// directories, and to the other of the two languages. The builder keys a
// function by its directory, so without this a function called only from
// another directory has no callers and its cryptography reads unreachable.
//
// It works on a copy: the graph of result is also exported as a graph
// fragment, whose calls keep the callee the source names, since a stitch
// links them itself.
func linkNativeGraph(result *engine.DepScanResult) *engine.DepScanResult {
	if result == nil || result.CallGraph == nil || (result.Ecosystem != ecosystemC && result.Ecosystem != ecosystemCPP) {
		return result
	}
	var macros map[string][]string
	if result.ProjectRoot != "" {
		var err error
		if macros, err = cpreproc.FunctionMacrosInDir(result.ProjectRoot); err != nil {
			log.Warn().Err(err).Msg("Not every C and C++ macro was read; calls through them may not link")
		}
	}
	// Both builders read the headers. A function of a file the graph already
	// has would be a second definition of its name, which links nothing.
	files := map[string]bool{}
	for _, fn := range result.CallGraph.Functions {
		files[fn.FilePath] = true
	}
	joined := callgraph.LinkNative(macros,
		copyNativeGraph(result.CallGraph, nil),
		copyNativeGraph(result.NativeSibling, files))

	graph := *result.CallGraph
	graph.Functions, graph.Callers = joined.Functions, joined.Callers
	graph.EdgeResolutions, graph.SourceSupertypes = joined.EdgeResolutions, joined.SourceSupertypes
	if sibling := result.NativeSibling; sibling != nil {
		graph.CPPBases = mergeMaps(graph.CPPBases, sibling.CPPBases)
		graph.ProjectDeclaredTypes = mergeMaps(graph.ProjectDeclaredTypes, sibling.ProjectDeclaredTypes)
		graph.ProjectDeclaredFunctions = mergeMaps(graph.ProjectDeclaredFunctions, sibling.ProjectDeclaredFunctions)
	}
	linked := *result
	linked.CallGraph = &graph
	return &linked
}

// mergeMaps returns a and b in one map, without changing either. The entries
// of a win.
func mergeMaps[V any](a, b map[string]V) map[string]V {
	if len(b) == 0 {
		return a
	}
	out := maps.Clone(b)
	maps.Copy(out, a)
	return out
}

// copyNativeGraph copies what callgraph.LinkNative changes of a graph, without
// the functions of the files in skip.
func copyNativeGraph(graph *callgraph.CallGraph, skip map[string]bool) *callgraph.CallGraph {
	if graph == nil {
		return nil
	}
	out := *graph
	out.Functions = make(map[string]*callgraph.FunctionDecl, len(graph.Functions))
	for key, fn := range graph.Functions {
		if skip[fn.FilePath] {
			continue
		}
		decl := *fn
		decl.Calls = slices.Clone(fn.Calls)
		out.Functions[key] = &decl
	}
	return &out
}

// calledIndirectly reports whether a C or C++ function no call was found to
// may still run. The graphs hold no call through a function pointer, a table of
// them or a virtual method, so only a function that nothing names, in a
// module with an entry point, is proven not to run.
func (ctx *exportBuildContext) calledIndirectly(fn *callgraph.FunctionDecl) bool {
	if fn == nil || ctx.userPackages == nil || (ctx.ecosystem != ecosystemC && ctx.ecosystem != ecosystemCPP) {
		return false
	}
	return !ctx.sharedTracer().DeadIfUncalled(fn, ctx.userPackages)
}
