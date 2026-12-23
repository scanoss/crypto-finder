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

package apiclient

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/rs/zerolog/log"
	"github.com/scanoss/reach/appreach"
	"github.com/scanoss/reach/graphfrag"

	"github.com/scanoss/reach/cryptoreach/conditioned"
	"github.com/scanoss/reach/cryptoreach/schema"
)

const (
	applicationReachabilityEndpoint = "/v3/cryptography/reachability/application"
	// ApplicationReachabilitySchemaVersion is the request schema of
	// /reachability/application this client speaks.
	ApplicationReachabilitySchemaVersion = "1"
	// maxApplicationResponseBytes bounds one answer: every finding of every
	// pinned dependency, with call chains when asked for.
	maxApplicationResponseBytes = 1 << 30
	// defaultMaxApplicationRequestBytes keeps each POST body safely below the
	// API gateway request-size cap. A larger one is sent as gzip; for a server
	// that does not take gzip it is split into call-site batches, merged locally.
	defaultMaxApplicationRequestBytes = 8 << 20
	// defaultMaxApplicationCallSites is the server's default per-request
	// external call cap.
	defaultMaxApplicationCallSites = 50000
	// maxApplicationRequestBatches caps how many call-site batches one
	// ApplicationReachability call may fan out into (proactively or on 413)
	// so an oversized fixed overhead (Dependencies + ConditionedRules) fails
	// fast instead of recursing down to single-call requests.
	maxApplicationRequestBatches = 64
)

// ApplicationDependency is one member of the project's pinned dependency closure.
type ApplicationDependency struct {
	// Purl is the dependency's package URL without a version.
	Purl    string `json:"purl"`
	Version string `json:"version"`
	// Direct marks a dependency the project declares itself.
	Direct bool `json:"direct"`
	// Requires lists the versionless purls this dependency depends on in the
	// project's resolved tree, each pinned elsewhere in the request.
	Requires []string `json:"requires,omitempty"`
	// Markers and Extras, for a Python dependency, are the PEP 508
	// environment markers under which the project installs it and the
	// extras it enables (informational: the closure is their union).
	Markers []string `json:"markers,omitempty"`
	Extras  []string `json:"extras,omitempty"`
}

// ApplicationReachabilityRequest is the body of POST /reachability/application: the
// pinned closure and the project's call sites into it, as a graph fragment
// holding the project's functions that call a dependency, those calls and the
// project's supertypes.
type ApplicationReachabilityRequest struct {
	SchemaVersion       string                         `json:"schema_version"`
	Dependencies        []ApplicationDependency        `json:"dependencies"`
	CallSites           *graphfrag.GraphFragmentExport `json:"call_sites"`
	IncludeCallChains   bool                           `json:"include_call_chains"`
	MaxChainsPerFinding int                            `json:"max_chains_per_finding,omitempty"`
	// ConditionedRules are the scan's conditioned rules for the closure's
	// ecosystem. The API specializes the closure's generic findings with them
	// over the values one dependency passes another, as a dependency scan
	// specialized them locally.
	ConditionedRules []conditioned.Rule `json:"conditioned_rules,omitempty"`
}

// ApplicationReachabilitySummary counts findings by verdict.
type ApplicationReachabilitySummary struct {
	Reachable   int `json:"reachable"`
	Unknown     int `json:"unknown"`
	Unreachable int `json:"unreachable"`
}

// ApplicationAsset is a dependency finding's asset with the server's verdict.
type ApplicationAsset struct {
	Asset schema.CryptographicAsset `json:"-"`
	// Reachability is reachable, unreachable or unknown.
	Reachability string `json:"reachability"`
	// ReachabilityReason says why an unknown verdict is unknown.
	ReachabilityReason string `json:"reachability_reason,omitempty"`
	// CallChains are the routes from the project that prove a verdict, in the
	// callgraph export's chain frame form, when the request asked for them.
	CallChains json.RawMessage `json:"call_chains,omitempty"`
	// Analysis is the callgraph export's analysis block for the finding.
	Analysis json.RawMessage `json:"analysis,omitempty"`
}

// applicationVerdict is the part of an asset that is the server's verdict.
type applicationVerdict struct {
	Reachability       string          `json:"reachability"`
	ReachabilityReason string          `json:"reachability_reason,omitempty"`
	CallChains         json.RawMessage `json:"call_chains,omitempty"`
	Analysis           json.RawMessage `json:"analysis,omitempty"`
}

// UnmarshalJSON reads the asset as the interim schema reads it and the
// verdict beside it. CryptographicAsset has its own decoder, so it cannot be
// embedded: its UnmarshalJSON would be promoted and drop the verdict.
func (a *ApplicationAsset) UnmarshalJSON(data []byte) error {
	if err := json.Unmarshal(data, &a.Asset); err != nil {
		return err
	}
	var verdict applicationVerdict
	if err := json.Unmarshal(data, &verdict); err != nil {
		return err
	}
	a.Reachability, a.ReachabilityReason = verdict.Reachability, verdict.ReachabilityReason
	a.CallChains, a.Analysis = verdict.CallChains, verdict.Analysis
	return nil
}

// ApplicationFinding is one file of a dependency with its findings.
type ApplicationFinding struct {
	// FilePath names the file as module@version/path.
	FilePath            string                 `json:"file_path"`
	Language            string                 `json:"language"`
	DependencyInfo      *schema.DependencyInfo `json:"dependency_info,omitempty"`
	CryptographicAssets []ApplicationAsset     `json:"cryptographic_assets"`
}

// ApplicationDependencyAnswer is the server's answer for one pinned dependency.
type ApplicationDependencyAnswer struct {
	Purl         string                         `json:"purl"`
	Version      string                         `json:"version"`
	Direct       bool                           `json:"direct"`
	InfoCode     string                         `json:"info_code"`
	InfoMessage  string                         `json:"info_message,omitempty"`
	RulesVersion string                         `json:"rules_version,omitempty"`
	Summary      ApplicationReachabilitySummary `json:"summary"`
	Findings     []ApplicationFinding           `json:"findings"`
}

// ApplicationReachability is the /reachability/application answer.
type ApplicationReachability struct {
	SchemaVersion string                         `json:"schema_version"`
	RulesVersion  string                         `json:"rules_version,omitempty"`
	Dependencies  []ApplicationDependencyAnswer  `json:"dependencies,omitempty"`
	Summary       ApplicationReachabilitySummary `json:"summary"`
	InfoCode      string                         `json:"info_code"`
	InfoMessage   string                         `json:"info_message,omitempty"`
	// RequestBytes and ResponseBytes are the sizes of the body sent and
	// received; they are not part of the answer.
	RequestBytes  int `json:"-"`
	ResponseBytes int `json:"-"`
}

func cloneSourceNodes(nodes []graphfrag.GraphFragmentSourceNode) []graphfrag.GraphFragmentSourceNode {
	if len(nodes) == 0 {
		return nil
	}
	out := make([]graphfrag.GraphFragmentSourceNode, len(nodes))
	for i := range nodes {
		out[i] = nodes[i]
		if nodes[i].Location != nil {
			loc := *nodes[i].Location
			out[i].Location = &loc
		}
		if len(nodes[i].SourceNodes) > 0 {
			out[i].SourceNodes = cloneSourceNodes(nodes[i].SourceNodes)
		}
	}
	return out
}

func cloneCallSite(cs *graphfrag.GraphFragmentCallSite) *graphfrag.GraphFragmentCallSite {
	if cs == nil {
		return nil
	}
	out := &graphfrag.GraphFragmentCallSite{
		Line:       cs.Line,
		Parameters: make([]graphfrag.GraphFragmentParameter, len(cs.Parameters)),
	}
	for i := range cs.Parameters {
		out.Parameters[i] = cs.Parameters[i]
		if len(cs.Parameters[i].SourceNodes) > 0 {
			out.Parameters[i].SourceNodes = cloneSourceNodes(cs.Parameters[i].SourceNodes)
		}
	}
	return out
}

func projectWireExternalCalls(calls []graphfrag.GraphFragmentExternal) []graphfrag.GraphFragmentExternal {
	out := make([]graphfrag.GraphFragmentExternal, 0, len(calls))
	for i := range calls {
		call := calls[i]
		call.ReceiverAlias = ""
		if call.EntryCall != nil && len(call.EntryCall.Parameters) == 0 {
			call.EntryCall = nil
		} else if call.EntryCall != nil {
			call.EntryCall = cloneCallSite(call.EntryCall)
		}
		out = append(out, call)
	}
	return out
}

func projectWireFunctions(fns []graphfrag.GraphFragmentFunction) ([]graphfrag.GraphFragmentFunction, map[string]string) {
	out := make([]graphfrag.GraphFragmentFunction, 0, len(fns))
	fnFile := make(map[string]string, len(fns))
	for i := range fns {
		fn := fns[i]
		fnFile[fn.Key] = fn.FilePath
		fn.ReturnSources = nil
		fn.ParameterNames = nil
		fn.WrittenParameters = nil
		fn.ReturnsCalls = nil
		out = append(out, fn)
	}
	return out, fnFile
}

func elideWireEntryCalls(calls []graphfrag.GraphFragmentExternal, fnFile map[string]string, meta *graphfrag.GraphFragmentScanMetadata) {
	hasEntryCall := false
	for i := range calls {
		if calls[i].EntryCall != nil {
			hasEntryCall = true
			graphfrag.ElideCallSiteFiles(calls[i].EntryCall, fnFile[calls[i].CallerKey])
		}
	}
	if !hasEntryCall {
		return
	}
	meta.ImplicitSourceFiles = true
	sharer := graphfrag.NewEntryCallSharer()
	for i := range calls {
		var enc []byte
		if calls[i].EntryCall != nil {
			var err error
			if enc, err = json.Marshal(calls[i].EntryCall); err != nil {
				continue
			}
		}
		shared := sharer.Share(calls[i].CallerKey, calls[i].Line, calls[i].StartCol, calls[i].EndCol, calls[i].Arity, enc)
		switch {
		case shared == nil && calls[i].EntryCall != nil:
			calls[i].EntryCall = nil
			meta.SharedEntryCalls = true
		case bytes.Equal(shared, []byte("{}")):
			calls[i].EntryCall = &graphfrag.GraphFragmentCallSite{}
			meta.SharedEntryCalls = true
		}
	}
}

// applicationWireRequest builds a compact, wire-compatible projection of
// request without mutating request or its nested CallSites graph:
//   - downgrades graph-fragment-1.43 to 1.42 and clears ReceiverAlias,
//   - strips function fields the server's ApplicationFragment/ToFragment never
//     reads (ReturnSources, ParameterNames, WrittenParameters, ReturnsCalls),
//   - drops parameterless EntryCall envelopes, and
//   - applies graphfrag's lossless 1.22 elisions (DerivedFunctionNames,
//     DerivedTargetNames, ImplicitSourceFiles, SharedEntryCalls) which the
//     server's ToFragment restores automatically via RestoreElided.
func applicationWireRequest(request *ApplicationReachabilityRequest) *ApplicationReachabilityRequest {
	if request == nil || request.CallSites == nil {
		return request
	}
	wire, sites := *request, *request.CallSites
	if sites.SchemaVersion == "graph-fragment-1.43" {
		sites.SchemaVersion = "graph-fragment-1.42"
	}

	calls := projectWireExternalCalls(sites.ExternalCalls)
	fns, fnFile := projectWireFunctions(sites.Functions)

	if len(fns) > 0 {
		sites.ScanMetadata.DerivedFunctionNames = graphfrag.ElideFunctionNames(fns)
	}
	if len(calls) > 0 {
		sites.ScanMetadata.DerivedTargetNames = graphfrag.ElideTargetNames(calls)
	}
	elideWireEntryCalls(calls, fnFile, &sites.ScanMetadata)

	sites.Functions = fns
	sites.ExternalCalls = calls
	sites.ScanMetadata.FunctionCount = len(fns)
	sites.ScanMetadata.ExternalCalls = len(calls)
	wire.CallSites = &sites
	return &wire
}

// applicationRequestOverheadBytes returns the marshaled size of request's
// fixed part (Dependencies, ConditionedRules, Supertypes, ServiceProviders)
// with empty Functions and ExternalCalls.
func applicationRequestOverheadBytes(request *ApplicationReachabilityRequest) int {
	if request == nil {
		return 0
	}
	base := *request
	if request.CallSites != nil {
		sites := *request.CallSites
		sites.Functions = nil
		sites.ExternalCalls = nil
		sites.ScanMetadata.FunctionCount = 0
		sites.ScanMetadata.ExternalCalls = 0
		base.CallSites = &sites
	}
	b, err := json.Marshal(&base)
	if err != nil {
		return 0
	}
	return len(b)
}

func (c *Client) applicationRequestLimits() (maxBytes, maxCallSites int) {
	maxBytes = c.maxApplicationRequestBytes
	if maxBytes <= 0 {
		maxBytes = defaultMaxApplicationRequestBytes
	}
	maxCallSites = c.maxApplicationCallSites
	if maxCallSites <= 0 {
		maxCallSites = defaultMaxApplicationCallSites
	}
	return maxBytes, maxCallSites
}

func externalCallCount(req *ApplicationReachabilityRequest) int {
	if req == nil || req.CallSites == nil {
		return 0
	}
	return len(req.CallSites.ExternalCalls)
}

// ApplicationReachability sends the project's pinned closure and call sites to
// the API and returns its verdict on every dependency finding. A request over
// the wire budget is sent as gzip. One that is still too large, has more calls
// than the server takes, or receives HTTP 413 is split across call-site batches
// and merged locally: each batch carries every dependency, so the server
// answers, and may charge, all of them again. The outcome is in InfoCode; a
// non-200 status is an error.
func (c *Client) ApplicationReachability(ctx context.Context, request *ApplicationReachabilityRequest) (*ApplicationReachability, error) {
	if err := CheckBaseURL(c.baseURL, c.allowHTTP); err != nil {
		return nil, err
	}
	budget := &batchBudget{
		overheadBytes: applicationRequestOverheadBytes(request),
		remaining:     maxApplicationRequestBatches,
	}
	return c.sendApplicationReachability(ctx, request, budget)
}

type batchBudget struct {
	overheadBytes int
	remaining     int
	// gzipRefused is set once the server answers that it cannot read gzip.
	gzipRefused bool
}

func (c *Client) sendApplicationReachability(ctx context.Context, request *ApplicationReachabilityRequest, budget *batchBudget) (*ApplicationReachability, error) {
	wire := applicationWireRequest(request)
	payload, err := json.Marshal(wire)
	if err != nil {
		return nil, fmt.Errorf("apiclient: encode application reachability request: %w", err)
	}
	maxBytes, maxCalls := c.applicationRequestLimits()
	wireCalls := externalCallCount(wire)
	body, encoding, err := encodeRequestBody(payload, maxBytes, budget.gzipRefused)
	if err != nil {
		return nil, err
	}
	if batches := proactiveBatchCount(len(body), wireCalls, maxBytes, maxCalls, budget); batches > 1 {
		log.Info().
			Int("payload_bytes", len(payload)).
			Int("external_calls", wireCalls).
			Int("batches", batches).
			Msg("Splitting large application reachability request into call-site batches")
		return c.sendSplitApplicationReachability(ctx, request, batches, budget)
	}

	resp, err := c.postApplicationReachability(ctx, body, encoding)
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := resp.Body.Close(); closeErr != nil {
			log.Debug().Err(closeErr).Msg("Failed to close application reachability response")
		}
	}()
	if encoding == encodingGzip && refusesGzip(resp.StatusCode) {
		log.Info().
			Int("status", resp.StatusCode).
			Msg("The API does not take a gzip application reachability request; sending it uncompressed")
		budget.gzipRefused = true
		return c.sendApplicationReachability(ctx, request, budget)
	}
	if resp.StatusCode == http.StatusRequestEntityTooLarge && canSplitAfter413(len(payload), externalCallCount(request), budget) {
		log.Info().
			Int("payload_bytes", len(payload)).
			Int("external_calls", wireCalls).
			Msg("Application reachability request returned HTTP 413; retrying in smaller call-site batches")
		return c.sendSplitApplicationReachability(ctx, request, 2, budget)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, c.handleHTTPError(resp, c.baseURL+applicationReachabilityEndpoint)
	}
	answerBody, err := io.ReadAll(io.LimitReader(resp.Body, maxApplicationResponseBytes))
	if err != nil {
		return nil, fmt.Errorf("apiclient: read application reachability response: %w", err)
	}
	var answer ApplicationReachability
	if err := json.Unmarshal(answerBody, &answer); err != nil {
		return nil, fmt.Errorf("apiclient: decode application reachability response: %w", err)
	}
	answer.RequestBytes, answer.ResponseBytes = len(body), len(answerBody)
	return &answer, nil
}

const encodingGzip = "gzip"

// postApplicationReachability posts one body, with its Content-Encoding when
// it has one. The caller closes the response.
func (c *Client) postApplicationReachability(ctx context.Context, body []byte, encoding string) (*http.Response, error) {
	url := c.baseURL + applicationReachabilityEndpoint
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("apiclient: create application reachability request: %w", err)
	}
	req.Header.Set(headerAPIKey, c.apiKey)
	req.Header.Set(headerUserAgent, UserAgent())
	req.Header.Set("Content-Type", "application/json")
	if encoding != "" {
		req.Header.Set("Content-Encoding", encoding)
	}

	// #nosec G704 -- URL is the configured API base URL plus a fixed endpoint.
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("apiclient: application reachability request: %w", err)
	}
	return resp, nil
}

// encodeRequestBody returns the body to send for payload and its
// Content-Encoding: gzip for one over maxBytes that fits compressed, else
// payload as is.
func encodeRequestBody(payload []byte, maxBytes int, gzipRefused bool) (body []byte, encoding string, err error) {
	if len(payload) <= maxBytes || gzipRefused {
		return payload, "", nil
	}
	packed, err := gzipBytes(payload)
	if err != nil {
		return nil, "", fmt.Errorf("apiclient: compress application reachability request: %w", err)
	}
	if len(packed) > maxBytes {
		return payload, "", nil
	}
	return packed, encodingGzip, nil
}

// refusesGzip reports whether status is how a server that does not take gzip
// answers it: 415, or 400 from one that reads the body as JSON.
func refusesGzip(status int) bool {
	return status == http.StatusUnsupportedMediaType || status == http.StatusBadRequest
}

// gzipBytes compresses body at the fastest level: a call-site graph shrinks
// about ten times with it, and little more with a slower one.
func gzipBytes(body []byte) ([]byte, error) {
	var out bytes.Buffer
	zw, err := gzip.NewWriterLevel(&out, gzip.BestSpeed)
	if err != nil {
		return nil, err
	}
	if _, err := zw.Write(body); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

func proactiveBatchCount(payloadBytes, callCount, maxBytes, maxCalls int, budget *batchBudget) int {
	if callCount <= 1 || budget.remaining <= 1 {
		return 1
	}
	if payloadBytes <= maxBytes && callCount <= maxCalls {
		return 1
	}
	var byteBatches int
	if payloadBytes > maxBytes {
		avail := maxBytes - budget.overheadBytes
		if avail <= 0 {
			// Fixed overhead alone exceeds the wire budget; splitting call
			// sites cannot make a batch fit, so let the request surface 413.
			return 1
		}
		callsBytes := max(payloadBytes-budget.overheadBytes, 1)
		byteBatches = (callsBytes-1)/avail + 1
	}
	callBatches := 0
	if callCount > maxCalls {
		callBatches = (callCount-1)/maxCalls + 1
	}
	batches := max(byteBatches, callBatches, 2)
	return min(batches, callCount, budget.remaining)
}

func canSplitAfter413(payloadBytes, callCount int, budget *batchBudget) bool {
	if callCount <= 1 || budget.remaining <= 1 {
		return false
	}
	// If the fixed overhead (Dependencies + ConditionedRules) already accounts
	// for virtually the entire rejected body, splitting call_sites cannot fix
	// the 413.
	return payloadBytes-budget.overheadBytes > 256
}

func (c *Client) sendSplitApplicationReachability(ctx context.Context, request *ApplicationReachabilityRequest, batches int, budget *batchBudget) (*ApplicationReachability, error) {
	chunks := splitApplicationRequest(request, batches)
	if len(chunks) <= 1 {
		return nil, NewHTTPError(http.StatusRequestEntityTooLarge, "Request body too large", c.baseURL+applicationReachabilityEndpoint)
	}
	budget.remaining -= len(chunks) - 1
	answers := make([]*ApplicationReachability, 0, len(chunks))
	for _, chunk := range chunks {
		ans, err := c.sendApplicationReachability(ctx, chunk, budget)
		if err != nil {
			return nil, err
		}
		answers = append(answers, ans)
	}
	return mergeApplicationReachabilityAnswers(answers), nil
}

func partitionExternalCalls(calls []graphfrag.GraphFragmentExternal, batches int) [][]graphfrag.GraphFragmentExternal {
	var groups [][]graphfrag.GraphFragmentExternal
	groupIndex := make(map[string]int)
	for i := range calls {
		ck := calls[i].CallerKey
		idx, ok := groupIndex[ck]
		if !ok {
			idx = len(groups)
			groupIndex[ck] = idx
			groups = append(groups, nil)
		}
		groups[idx] = append(groups[idx], calls[i])
	}

	if len(groups) >= batches {
		slices := packCallerGroups(groups, len(calls), batches)
		if len(slices) > 1 {
			return slices
		}
	}
	chunkSize := (len(calls)-1)/batches + 1
	out := make([][]graphfrag.GraphFragmentExternal, 0, batches)
	for start := 0; start < len(calls); start += chunkSize {
		out = append(out, calls[start:min(start+chunkSize, len(calls))])
	}
	return out
}

func packCallerGroups(groups [][]graphfrag.GraphFragmentExternal, totalCalls, batches int) [][]graphfrag.GraphFragmentExternal {
	if totalCalls <= 0 || batches <= 0 {
		return nil
	}
	target := (totalCalls-1)/batches + 1
	capHint := totalCalls / batches
	out := make([][]graphfrag.GraphFragmentExternal, 0, batches)
	current := make([]graphfrag.GraphFragmentExternal, 0, capHint)
	for i, g := range groups {
		remainingGroups := len(groups) - i
		remainingBatches := batches - len(out)
		if len(current) > 0 && (len(current)+len(g) > target || remainingGroups < remainingBatches) && len(out) < batches-1 {
			out = append(out, current)
			current = make([]graphfrag.GraphFragmentExternal, 0, capHint)
		}
		current = append(current, g...)
	}
	if len(current) > 0 {
		out = append(out, current)
	}
	return out
}

func functionsForCallSlice(slice []graphfrag.GraphFragmentExternal, fnByKey map[string]graphfrag.GraphFragmentFunction) []graphfrag.GraphFragmentFunction {
	seen := make(map[string]bool, len(slice))
	var fns []graphfrag.GraphFragmentFunction
	for i := range slice {
		ck := slice[i].CallerKey
		if seen[ck] {
			continue
		}
		seen[ck] = true
		if fn, ok := fnByKey[ck]; ok {
			fns = append(fns, fn)
		}
	}
	return fns
}

// splitApplicationRequest partitions request.CallSites.ExternalCalls into at
// most batches non-empty slices, keeping each caller's calls together when
// possible and including only the Functions referenced by each batch.
func splitApplicationRequest(request *ApplicationReachabilityRequest, batches int) []*ApplicationReachabilityRequest {
	if request == nil || request.CallSites == nil || len(request.CallSites.ExternalCalls) <= 1 || batches <= 1 {
		return []*ApplicationReachabilityRequest{request}
	}
	calls := request.CallSites.ExternalCalls
	callSlices := partitionExternalCalls(calls, min(batches, len(calls)))

	fnByKey := make(map[string]graphfrag.GraphFragmentFunction, len(request.CallSites.Functions))
	for i := range request.CallSites.Functions {
		fnByKey[request.CallSites.Functions[i].Key] = request.CallSites.Functions[i]
	}

	out := make([]*ApplicationReachabilityRequest, 0, len(callSlices))
	for _, slice := range callSlices {
		fns := functionsForCallSlice(slice, fnByKey)
		batchReq, batchSites := *request, *request.CallSites
		batchSites.Functions = fns
		batchSites.ExternalCalls = slice
		batchSites.ScanMetadata.FunctionCount = len(fns)
		batchSites.ScanMetadata.ExternalCalls = len(slice)
		batchReq.CallSites = &batchSites
		out = append(out, &batchReq)
	}
	return out
}

func reachabilityRank(verdict string) int {
	switch verdict {
	case graphfrag.ReachabilityReachable:
		return 3
	case graphfrag.ReachabilityUnknown:
		return 2
	case graphfrag.ReachabilityUnreachable:
		return 1
	default:
		return 0
	}
}

func assetMergeKey(a *ApplicationAsset) string {
	ruleID := ""
	if len(a.Asset.Rules) > 0 {
		ruleID = a.Asset.Rules[0].ID
	}
	return fmt.Sprintf("%s\x00%s\x00%d:%d:%d:%d\x00%s\x00%s",
		a.Asset.FindingID, ruleID,
		a.Asset.StartLine, a.Asset.EndLine, a.Asset.StartCol, a.Asset.EndCol,
		a.Asset.ConditionedValue, a.Asset.Match)
}

func preferApplicationAsset(existing, candidate *ApplicationAsset) ApplicationAsset {
	er, cr := reachabilityRank(existing.Reachability), reachabilityRank(candidate.Reachability)
	if cr > er {
		return *candidate
	}
	if cr < er {
		return *existing
	}
	if len(existing.CallChains) == 0 && len(candidate.CallChains) > 0 {
		return *candidate
	}
	if existing.ReachabilityReason == "" && candidate.ReachabilityReason != "" {
		return *candidate
	}
	return *existing
}

type mergedFileState struct {
	finding  ApplicationFinding
	assetIdx map[string]int
}

type mergedDepState struct {
	dep     ApplicationDependencyAnswer
	files   []*mergedFileState
	fileIdx map[string]int
}

func (ds *mergedDepState) addDependency(d *ApplicationDependencyAnswer) {
	ds.dep.Direct = ds.dep.Direct || d.Direct
	// A dependency's answer is complete only when every batch answered READY:
	// preserve any non-READY code so downstream merging and offline fallback
	// do not treat verdicts omitted by an incomplete batch as unreachable.
	if ds.dep.InfoCode == componentReady && d.InfoCode != componentReady {
		ds.dep.InfoCode = d.InfoCode
		ds.dep.InfoMessage = d.InfoMessage
	}
	if ds.dep.RulesVersion == "" {
		ds.dep.RulesVersion = d.RulesVersion
	}
	for i := range d.Findings {
		ds.addFinding(&d.Findings[i])
	}
}

func (ds *mergedDepState) addFinding(f *ApplicationFinding) {
	fidx, ok := ds.fileIdx[f.FilePath]
	if !ok {
		fidx = len(ds.files)
		ds.fileIdx[f.FilePath] = fidx
		ds.files = append(ds.files, &mergedFileState{
			finding: ApplicationFinding{
				FilePath:       f.FilePath,
				Language:       f.Language,
				DependencyInfo: f.DependencyInfo,
			},
			assetIdx: make(map[string]int),
		})
	}
	fs := ds.files[fidx]
	for i := range f.CryptographicAssets {
		asset := &f.CryptographicAssets[i]
		ak := assetMergeKey(asset)
		if aidx, seen := fs.assetIdx[ak]; seen {
			fs.finding.CryptographicAssets[aidx] = preferApplicationAsset(&fs.finding.CryptographicAssets[aidx], asset)
		} else {
			fs.assetIdx[ak] = len(fs.finding.CryptographicAssets)
			fs.finding.CryptographicAssets = append(fs.finding.CryptographicAssets, *asset)
		}
	}
}

// narrowedByWholeProject reports whether the engine drops a dependency's
// uncertain calls by what the whole project reaches: the classes it
// instantiates (Python) or the modules it loads (Node). A batch holds only
// some of the project's calls, so its unreachable verdict there may be unknown
// for the whole project. Other ecosystems follow each call on its own, and
// the union of the batches is the whole answer.
func narrowedByWholeProject(purl string) bool {
	return strings.HasPrefix(purl, "pkg:pypi/") || strings.HasPrefix(purl, "pkg:npm/")
}

func (ds *mergedDepState) finalize() ApplicationDependencyAnswer {
	if narrowedByWholeProject(ds.dep.Purl) {
		for _, fs := range ds.files {
			for i := range fs.finding.CryptographicAssets {
				a := &fs.finding.CryptographicAssets[i]
				if a.Reachability == graphfrag.ReachabilityUnreachable {
					a.Reachability, a.ReachabilityReason = graphfrag.ReachabilityUnknown, appreach.ReasonSearchCapped
				}
			}
		}
	}
	ds.dep.Findings = make([]ApplicationFinding, 0, len(ds.files))
	ds.dep.Summary = ApplicationReachabilitySummary{}
	for _, fs := range ds.files {
		for i := range fs.finding.CryptographicAssets {
			switch fs.finding.CryptographicAssets[i].Reachability {
			case graphfrag.ReachabilityReachable:
				ds.dep.Summary.Reachable++
			case graphfrag.ReachabilityUnknown:
				ds.dep.Summary.Unknown++
			default:
				ds.dep.Summary.Unreachable++
			}
		}
		ds.dep.Findings = append(ds.dep.Findings, fs.finding)
	}
	return ds.dep
}

func mergeApplicationReachabilityAnswers(answers []*ApplicationReachability) *ApplicationReachability {
	if len(answers) == 0 {
		return &ApplicationReachability{}
	}
	if len(answers) == 1 {
		return answers[0]
	}

	merged := &ApplicationReachability{
		SchemaVersion: answers[0].SchemaVersion,
		RulesVersion:  answers[0].RulesVersion,
		InfoCode:      answers[0].InfoCode,
		InfoMessage:   answers[0].InfoMessage,
	}

	var deps []*mergedDepState
	depIdx := make(map[string]int)

	for _, ans := range answers {
		if ans == nil {
			continue
		}
		merged.RequestBytes += ans.RequestBytes
		merged.ResponseBytes += ans.ResponseBytes
		if merged.RulesVersion == "" {
			merged.RulesVersion = ans.RulesVersion
		}
		if merged.InfoCode == componentReady && ans.InfoCode != componentReady {
			merged.InfoCode = ans.InfoCode
			merged.InfoMessage = ans.InfoMessage
		}
		for i := range ans.Dependencies {
			d := &ans.Dependencies[i]
			dk := d.Purl + "@" + d.Version
			idx, ok := depIdx[dk]
			if !ok {
				idx = len(deps)
				depIdx[dk] = idx
				deps = append(deps, &mergedDepState{
					dep: ApplicationDependencyAnswer{
						Purl:         d.Purl,
						Version:      d.Version,
						Direct:       d.Direct,
						InfoCode:     d.InfoCode,
						InfoMessage:  d.InfoMessage,
						RulesVersion: d.RulesVersion,
					},
					fileIdx: make(map[string]int),
				})
			}
			deps[idx].addDependency(d)
		}
	}

	merged.Dependencies = make([]ApplicationDependencyAnswer, 0, len(deps))
	for _, ds := range deps {
		dep := ds.finalize()
		merged.Summary.Reachable += dep.Summary.Reachable
		merged.Summary.Unknown += dep.Summary.Unknown
		merged.Summary.Unreachable += dep.Summary.Unreachable
		merged.Dependencies = append(merged.Dependencies, dep)
	}
	return merged
}
