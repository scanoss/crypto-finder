// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: GPL-2.0-only

package scan

import (
	"maps"
	"slices"
	"sort"
	"strconv"

	"github.com/rs/zerolog/log"
	"github.com/scanoss/reach/callgraph"
)

// maxConditionedSelectorValues bounds the distinct values one parameter may
// contribute to specialization. Hitting it is logged and reported: the
// specialized findings and their anchor read analysis.call_chains as partial.
const maxConditionedSelectorValues = 256

// maxConditionedWalkDepth bounds how many callers deep the value enumeration
// follows a parameter. It is independent of the chain export, which has no
// depth cap: the walk is exponential in fan-in, so it needs its own bound.
const maxConditionedWalkDepth = 32

// conditionedValueEnumerator finds every distinct value that reaches a
// selector argument by following its PARAMETER provenance through all callers,
// independent of the sampled call chains. Each step reuses the chain step
// itself (buildEntryCall, then propagateParameterProvenance), so one value
// resolves the same way here as on an exported chain.
type conditionedValueEnumerator struct {
	ctx      *exportBuildContext
	maxDepth int
	maxValue int
	memo     map[string][]conditionedUpstreamCall
	onStack  map[string]bool
	// walkMemo holds every (function, parameter) result of the current
	// top-level walk, partial ones included. A cycle or the depth cap makes a
	// result partial from that entry, and memo keeps only complete ones, so
	// without this every function below a recursion was re-walked once per
	// path: exponential in the fan-in depth. Reusing a partial result within
	// one walk loses nothing at its root, because a value cut at an ancestor
	// still on the stack reaches the root through that ancestor's own walk.
	walkMemo map[string][]conditionedUpstreamCall
	// walks counts collectCallerArguments calls, for tests of the walk's cost.
	walks int
	// truncated records that the depth cap or the value bound cut an
	// enumeration, so a caller value may be missing. A cycle does not set it:
	// a value cut at an ancestor still on the stack reaches the root through
	// that ancestor's own walk. terminalVariants resets it per call.
	truncated bool
	// dynamic records that some route into the parameter being walked carries
	// no resolved value: a call site passes a dynamic expression, or nothing
	// calls the function at all. dynamicMemo remembers it per (function,
	// parameter), so a cached walk still reports it. terminalVariants resets
	// dynamic per parameter.
	dynamic     bool
	dynamicMemo map[string]bool
	// inputs collects the runtime inputs (env:NAME, argv:1, property:KEY)
	// the routes into the walked parameter read, and inputsMemo keeps them
	// per (function, parameter) as dynamicMemo does.
	inputs     map[string]struct{}
	inputsMemo map[string]map[string]struct{}
}

// conditionedUpstreamCall is the argument list of one call into a function,
// with provenance already propagated from that call's own callers.
type conditionedUpstreamCall struct {
	params   []callGraphParameter
	filePath string
	line     int
	// value is the resolved argument that fills the walked parameter.
	value string
}

func newConditionedValueEnumerator(ctx *exportBuildContext) *conditionedValueEnumerator {
	return &conditionedValueEnumerator{
		ctx:         ctx,
		maxDepth:    maxConditionedWalkDepth,
		maxValue:    maxConditionedSelectorValues,
		memo:        make(map[string][]conditionedUpstreamCall),
		onStack:     make(map[string]bool),
		dynamicMemo: make(map[string]bool),
		inputsMemo:  make(map[string]map[string]struct{}),
	}
}

// terminalVariants returns copies of the terminal call's parameters, one per
// distinct caller value of each unresolved parameter. truncated reports that
// the depth cap or the value bound cut an enumeration, so some caller value
// may be missing from the result. dynamic holds the parameter indices that
// some route reaches with no resolved value, which no variant stands for,
// each with the sorted runtime inputs those routes read, when they name one.
func (e *conditionedValueEnumerator) terminalVariants(owner callgraph.FunctionID, params []callGraphParameter) (variants [][]callGraphParameter, truncated bool, dynamic map[int][]string) {
	e.truncated = false
	dynamic = make(map[int][]string)
	for index := range params {
		if params[index].ResolvedValue != "" {
			continue
		}
		e.walkMemo = make(map[string][]conditionedUpstreamCall)
		e.dynamic = false
		e.inputs = make(map[string]struct{})
		resolved, _ := e.resolveVariants(owner, params, index, 0)
		variants = append(variants, resolved...)
		if e.dynamic || len(e.inputs) > 0 {
			dynamic[index] = slices.Sorted(maps.Keys(e.inputs))
		}
	}
	return variants, e.truncated, dynamic
}

// resolveVariants returns copies of params, a call made inside owner, in which
// params[index] resolved through owner's callers: one copy per distinct value.
// complete is false when a cycle, the depth cap or the value bound cut the walk.
func (e *conditionedValueEnumerator) resolveVariants(
	owner callgraph.FunctionID,
	params []callGraphParameter,
	index, depth int,
) (variants [][]callGraphParameter, complete bool) {
	if params[index].ResolvedValue != "" {
		return [][]callGraphParameter{params}, true
	}
	if set, ok := exactValueSet(params[index].SourceNodes); ok {
		return e.valueSetVariants(owner, params, index, set)
	}
	complete = true
	seen := make(map[string]struct{})
	for _, input := range exportRuntimeSources(params[index].SourceNodes) {
		if input.Key != "" {
			e.inputs[string(input.Kind)+":"+input.Key] = struct{}{}
		}
	}
	callerIndices := propagatedParameterIndices(params[index].SourceNodes)
	if len(callerIndices) == 0 {
		e.dynamic = true
	}
	for _, callerIndex := range callerIndices {
		upstream, upstreamComplete := e.callerArguments(owner, callerIndex, depth)
		if upstreamComplete && len(upstream) == 0 {
			e.dynamic = true
		}
		complete = complete && upstreamComplete
		for _, call := range upstream {
			variant := cloneCallGraphParameters(params)
			propagateParameterProvenance(variant, call.params, call.filePath, call.line)
			admitted, full := e.admit(seen, variant[index].ResolvedValue)
			if full {
				e.logValueBound(owner, index)
				return variants, false
			}
			if admitted {
				variants = append(variants, variant)
			}
		}
	}
	return variants, complete
}

// valueSetVariants returns one copy of params per value of set, the finite
// set params[index] always holds (see withSetValue).
func (e *conditionedValueEnumerator) valueSetVariants(
	owner callgraph.FunctionID,
	params []callGraphParameter,
	index int,
	set []string,
) (variants [][]callGraphParameter, complete bool) {
	seen := make(map[string]struct{})
	for _, value := range set {
		admitted, full := e.admit(seen, value)
		if full {
			e.logValueBound(owner, index)
			return variants, false
		}
		if admitted {
			variants = append(variants, withSetValue(params, index, value))
		}
	}
	return variants, true
}

// expandValueSets returns params once per combination of the values its
// unresolved arguments that hold a finite set may take, each argument then
// resolved to one value. params comes back unchanged when no argument holds a
// set, or when the combinations would exceed maxConditionedSelectorValues: an
// unresolved argument names no rule, so the generic anchor stays.
func expandValueSets(params []callGraphParameter) [][]callGraphParameter {
	variants := [][]callGraphParameter{params}
	for index := range params {
		if params[index].ResolvedValue != "" {
			continue
		}
		set, ok := exactValueSet(params[index].SourceNodes)
		if !ok {
			continue
		}
		if len(variants)*len(set) > maxConditionedSelectorValues {
			return [][]callGraphParameter{params}
		}
		next := make([][]callGraphParameter, 0, len(variants)*len(set))
		for _, variant := range variants {
			for _, value := range set {
				next = append(next, withSetValue(variant, index, value))
			}
		}
		variants = next
	}
	return variants
}

// withSetValue returns a copy of params whose argument at index is value
// alone, so it propagates to a callee like a literal would.
func withSetValue(params []callGraphParameter, index int, value string) []callGraphParameter {
	var location *exportSourceLocation
	if nodes := params[index].SourceNodes; len(nodes) > 0 && nodes[0].Location != nil {
		loc := *nodes[0].Location
		location = &loc
	}
	variant := cloneCallGraphParameters(params)
	variant[index].SourceNodes = []exportSourceNode{{Type: sourceNodeTypeValue, Value: value, Location: location}}
	variant[index].ResolvedValue = value
	return variant
}

// exactValueSet is the finite set of values an argument always holds, by the
// rule reach's graphfrag.ExactValueSet applies to a stored graph: a node with
// no sources carrying an exhaustive MayValues (a Java getter, enum accessor or
// concatenation the call graph folded into a set), or a VARIABLE, FIELD or
// PARAMETER whose sources read as one. A PARAMETER's sources are the
// provenance every caller agrees on (resolveIncomingParameterSources), as
// resolveSimpleExportSourceValueNode reads them. Following a chain may append
// that provenance a second time, so a list whose every node reads as the same
// set reads as that set. A non-exhaustive MayValues lists what the argument
// may hold, not all of it, and is never read as a set.
func exactValueSet(nodes []exportSourceNode) ([]string, bool) {
	var set []string
	for i := range nodes {
		nodeSet, ok := exactNodeValueSet(&nodes[i])
		if !ok || (set != nil && !slices.Equal(set, nodeSet)) {
			return nil, false
		}
		set = nodeSet
	}
	return set, set != nil
}

func exactNodeValueSet(node *exportSourceNode) ([]string, bool) {
	switch {
	case node.runtime != nil:
		return nil, false
	case node.mayValuesExhaustive && len(node.mayValues) > 0 && len(node.SourceNodes) == 0:
		return node.mayValues, true
	case node.Type == sourceNodeTypeVariable || node.Type == sourceNodeTypeField || node.Type == sourceNodeTypeParameter:
		return exactValueSet(node.SourceNodes)
	}
	return nil, false
}

// callerArguments returns the argument lists of every call into fn whose
// argument at index resolved, one per distinct value of that argument.
func (e *conditionedValueEnumerator) callerArguments(fn callgraph.FunctionID, index, depth int) ([]conditionedUpstreamCall, bool) {
	key := fn.String() + "\x00" + strconv.Itoa(index)
	if cached, ok := e.memo[key]; ok {
		e.dynamic = e.dynamic || e.dynamicMemo[key]
		maps.Copy(e.inputs, e.inputsMemo[key])
		return cached, true
	}
	if cached, ok := e.walkMemo[key]; ok {
		e.dynamic = e.dynamic || e.dynamicMemo[key]
		maps.Copy(e.inputs, e.inputsMemo[key])
		return cached, false
	}
	if e.onStack[key] {
		return nil, false
	}
	if depth >= e.maxDepth {
		e.truncated = true
		log.Warn().Str("function", fn.String()).Int("parameter_index", index).Int("max_depth", e.maxDepth).
			Msg("Selector value enumeration hit the depth cap; remaining caller values are not specialized")
		return nil, false
	}
	e.onStack[key] = true
	outerDynamic, outerInputs := e.dynamic, e.inputs
	e.dynamic, e.inputs = false, make(map[string]struct{})
	calls, complete := e.collectCallerArguments(fn, index, depth)
	delete(e.onStack, key)
	if e.dynamic {
		e.dynamicMemo[key] = true
	}
	e.inputsMemo[key] = e.inputs
	maps.Copy(outerInputs, e.inputs)
	e.dynamic, e.inputs = e.dynamic || outerDynamic, outerInputs
	// A walk a cycle cut short is only partial from this entry; recompute it
	// from the next one instead of caching the partial set.
	if complete {
		e.memo[key] = calls
	} else if e.walkMemo != nil {
		e.walkMemo[key] = calls
	}
	return calls, complete
}

func (e *conditionedValueEnumerator) collectCallerArguments(fn callgraph.FunctionID, index, depth int) ([]conditionedUpstreamCall, bool) {
	e.walks++
	complete := true
	seen := make(map[string]struct{})
	var calls []conditionedUpstreamCall
	for _, callerKey := range e.ctx.reverseCallersOf(fn.String()) {
		callerFn := e.ctx.graph.Functions[callerKey]
		if callerFn == nil {
			continue
		}
		for _, call := range matchingInvocations(callerFn, fn.String()) {
			site, siteComplete := e.callSiteArguments(callerFn, call, fn, index, depth)
			complete = complete && siteComplete
			for _, upstream := range site {
				admitted, full := e.admit(seen, upstream.value)
				if full {
					e.logValueBound(fn, index)
					return calls, false
				}
				if admitted {
					calls = append(calls, upstream)
				}
			}
		}
	}
	return calls, complete
}

// callSiteArguments builds the argument list of one call into fn, exactly as an
// exported chain's entry_call, and resolves its argument at index upstream.
func (e *conditionedValueEnumerator) callSiteArguments(
	callerFn *callgraph.FunctionDecl,
	call *callgraph.FunctionCall,
	fn callgraph.FunctionID,
	index, depth int,
) ([]conditionedUpstreamCall, bool) {
	filePath := call.FilePath
	if filePath == "" {
		filePath = callerFn.FilePath
	}
	entry := buildEntryCall(e.ctx, e.ctx.graph, callerFn.ID, filePath, call.Line, call.StartCol, call.EndCol, fn)
	slot, ok := parameterArgumentSlot(entry.Parameters, index, e.parameterName(fn, index))
	if !ok {
		// The call passes the parameter by a form no position resolves, or
		// leaves it to its default: its value is unknown.
		e.dynamic = true
		return nil, true
	}
	variants, complete := e.resolveVariants(callerFn.ID, entry.Parameters, slot, depth+1)
	calls := make([]conditionedUpstreamCall, len(variants))
	for i := range variants {
		calls[i] = conditionedUpstreamCall{params: variants[i], filePath: entry.FilePath, line: entry.Line, value: variants[i][slot].ResolvedValue}
	}
	return calls, complete
}

func (e *conditionedValueEnumerator) parameterName(fn callgraph.FunctionID, index int) string {
	if decl := e.ctx.graph.Functions[fn.String()]; decl != nil && index < len(decl.Parameters) {
		return decl.Parameters[index].Name
	}
	return ""
}

// admit records a new resolved value. full reports that the bound was reached
// before this new value could be added.
func (e *conditionedValueEnumerator) admit(seen map[string]struct{}, value string) (admitted, full bool) {
	if _, duplicate := seen[value]; value == "" || duplicate {
		return false, false
	}
	if len(seen) >= e.maxValue {
		return false, true
	}
	seen[value] = struct{}{}
	return true, false
}

func (e *conditionedValueEnumerator) logValueBound(fn callgraph.FunctionID, index int) {
	e.truncated = true
	log.Warn().Str("function", fn.String()).Int("parameter_index", index).Int("max_values", e.maxValue).
		Msg("Selector value enumeration hit its bound; remaining caller values are not specialized")
}

// propagatedParameterIndices lists the caller parameter indices that
// propagateSourceNodeChildren would fill for these nodes: top-level PARAMETER
// nodes and those nested under CALL_RESULT nodes.
func propagatedParameterIndices(nodes []exportSourceNode) []int {
	set := make(map[int]struct{})
	collectPropagatedParameterIndices(nodes, set)
	indices := make([]int, 0, len(set))
	for index := range set {
		indices = append(indices, index)
	}
	sort.Ints(indices)
	return indices
}

func collectPropagatedParameterIndices(nodes []exportSourceNode, set map[int]struct{}) {
	for i := range nodes {
		if nodes[i].runtime != nil {
			continue
		}
		switch nodes[i].Type {
		case sourceNodeTypeCallResult:
			collectPropagatedParameterIndices(nodes[i].SourceNodes, set)
		case sourceNodeTypeParameter:
			if nodes[i].ParameterIndex != nil && *nodes[i].ParameterIndex >= 0 {
				set[*nodes[i].ParameterIndex] = struct{}{}
			}
		}
	}
}

// exportRuntimeSources lists the runtime inputs nodes read their value from,
// keyless ones included. A runtime node's children are its key, not its
// value, so the walk stops at it.
func exportRuntimeSources(nodes []exportSourceNode) []callgraph.RuntimeSource {
	var sources []callgraph.RuntimeSource
	for i := range nodes {
		if nodes[i].runtime != nil {
			sources = append(sources, *nodes[i].runtime)
			continue
		}
		sources = append(sources, exportRuntimeSources(nodes[i].SourceNodes)...)
	}
	return sources
}

func exportRuntimeSource(node *callgraph.SourceNode) *callgraph.RuntimeSource {
	if source, ok := node.RuntimeSource(); ok {
		return &source
	}
	return nil
}
