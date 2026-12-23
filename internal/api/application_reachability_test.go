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
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/scanoss/reach/graphfrag"
)

const readyApplicationResponse = `{
  "schema_version": "1",
  "rules_version": "v1.48.0",
  "info_code": "READY",
  "info_message": "1 of 1 dependencies have reachability data",
  "summary": {"reachable": 1, "unknown": 1, "unreachable": 0},
  "dependencies": [{
    "purl": "pkg:maven/commons-codec/commons-codec",
    "version": "1.17.0",
    "direct": true,
    "info_code": "READY",
    "summary": {"reachable": 1, "unknown": 1, "unreachable": 0},
    "finding_count": 2,
    "findings": [{
      "file_path": "commons-codec:commons-codec@1.17.0/org/apache/commons/codec/digest/DigestUtils.java",
      "language": "java",
      "dependency_info": {"module": "commons-codec:commons-codec", "version": "1.17.0", "purl": "pkg:maven/commons-codec/commons-codec@1.17.0"},
      "cryptographic_assets": [{
        "finding_id": "1a2b3c4d",
        "match": "MessageDigest.getInstance(algorithm)",
        "source": "indirect",
        "start_line": 216,
        "end_line": 216,
        "metadata": {"assetType": "algorithm", "algorithmName": "MD5"},
        "rules": [{"id": "jca.algorithm.hash.md5"}],
        "reachability": "reachable",
        "analysis": {"call_chains": "complete", "route_evidence": "direct"},
        "call_chains": [[{"function_key": "app.(Main).run#0"}]]
      }, {
        "finding_id": "5e6f7a8b",
        "match": "MessageDigest.getInstance(\"SHA-1\")",
        "source": "indirect",
        "start_line": 300,
        "end_line": 300,
        "metadata": {"assetType": "algorithm", "algorithmName": "SHA-1"},
        "rules": [{"id": "jca.algorithm.hash.sha1"}],
        "reachability": "unknown",
        "reachability_reason": "ambiguous_dispatch"
      }]
    }]
  }]
}`

func TestApplicationReachability_SendsOneRequest(t *testing.T) {
	requests := 0
	client := serveComponent(t, http.StatusOK, readyApplicationResponse, func(r *http.Request, body []byte) {
		requests++
		if r.Method != http.MethodPost || r.URL.Path != "/v3/cryptography/reachability/application" {
			t.Errorf("request = %s %s", r.Method, r.URL.Path)
		}
		if got := r.Header.Get("x-api-key"); got != "test-key" {
			t.Errorf("x-api-key = %q", got)
		}
		var fields struct {
			SchemaVersion       string                        `json:"schema_version"`
			Dependencies        []ApplicationDependency       `json:"dependencies"`
			CallSites           graphfrag.GraphFragmentExport `json:"call_sites"`
			IncludeCallChains   bool                          `json:"include_call_chains"`
			MaxChainsPerFinding int                           `json:"max_chains_per_finding"`
		}
		if err := json.Unmarshal(body, &fields); err != nil {
			t.Fatalf("request body is not JSON: %v", err)
		}
		sites := fields.CallSites
		if len(sites.ExternalCalls) != 1 || sites.ExternalCalls[0].CallerKey != "client.run" || sites.ExternalCalls[0].ReceiverAlias != "" {
			t.Errorf("unexpected external calls: %+v", sites.ExternalCalls)
		}
		if fields.SchemaVersion != "1" || len(fields.Dependencies) != 2 || !fields.Dependencies[0].Direct ||
			fields.Dependencies[0].Requires[0] != "pkg:maven/b/b" {
			t.Errorf("request = %+v", fields)
		}
		if fields.CallSites.SchemaVersion != "graph-fragment-1.42" || !fields.IncludeCallChains || fields.MaxChainsPerFinding != 1 {
			t.Errorf("call sites %v, chains %v/%d", fields.CallSites.SchemaVersion, fields.IncludeCallChains, fields.MaxChainsPerFinding)
		}
	})

	request := &ApplicationReachabilityRequest{
		SchemaVersion: ApplicationReachabilitySchemaVersion,
		Dependencies: []ApplicationDependency{
			{Purl: "pkg:maven/a/a", Version: "1.0", Direct: true, Requires: []string{"pkg:maven/b/b"}},
			{Purl: "pkg:maven/b/b", Version: "2.0"},
		},
		CallSites: &graphfrag.GraphFragmentExport{
			SchemaVersion: graphfrag.SchemaVersion,
			ExternalCalls: []graphfrag.GraphFragmentExternal{{CallerKey: "client.run", ReceiverAlias: "client.digest"}},
		},
		IncludeCallChains:   true,
		MaxChainsPerFinding: 1,
	}
	answer, err := client.ApplicationReachability(context.Background(), request)
	if err != nil {
		t.Fatalf("ApplicationReachability: %v", err)
	}
	if request.CallSites.SchemaVersion != graphfrag.SchemaVersion || request.CallSites.ExternalCalls[0].ReceiverAlias != "client.digest" {
		t.Fatal("wire projection mutated the local graph")
	}
	if requests != 1 {
		t.Errorf("requests = %d, want 1", requests)
	}
	if answer.RequestBytes == 0 || answer.ResponseBytes != len(readyApplicationResponse) {
		t.Errorf("sizes = %d up, %d down", answer.RequestBytes, answer.ResponseBytes)
	}
}

// The asset type has its own UnmarshalJSON; the verdict beside it must
// survive decoding, as must the asset itself.
func TestApplicationReachability_DecodesVerdictsBesideAssets(t *testing.T) {
	client := serveComponent(t, http.StatusOK, readyApplicationResponse, nil)

	answer, err := client.ApplicationReachability(context.Background(), &ApplicationReachabilityRequest{SchemaVersion: "1"})
	if err != nil {
		t.Fatalf("ApplicationReachability: %v", err)
	}
	if answer.InfoCode != "READY" || len(answer.Dependencies) != 1 || answer.Summary.Reachable != 1 {
		t.Fatalf("answer = %+v", answer)
	}
	assets := answer.Dependencies[0].Findings[0].CryptographicAssets
	if len(assets) != 2 {
		t.Fatalf("assets = %d", len(assets))
	}
	reached, unknown := assets[0], assets[1]
	if reached.Reachability != "reachable" || len(reached.CallChains) == 0 || len(reached.Analysis) == 0 {
		t.Errorf("reachable asset verdict = %q, chains %s, analysis %s", reached.Reachability, reached.CallChains, reached.Analysis)
	}
	if unknown.Reachability != "unknown" || unknown.ReachabilityReason != "ambiguous_dispatch" {
		t.Errorf("unknown asset verdict = %q (%q)", unknown.Reachability, unknown.ReachabilityReason)
	}
	if reached.Asset.StartLine != 216 || reached.Asset.Match != "MessageDigest.getInstance(algorithm)" ||
		len(reached.Asset.Rules) != 1 || reached.Asset.Metadata["algorithmName"] != "MD5" {
		t.Errorf("asset = %+v", reached.Asset)
	}
}

func TestApplicationReachability_NonOKIsAnError(t *testing.T) {
	client := serveComponent(t, http.StatusUnauthorized, `{"error":"no"}`, nil)
	if _, err := client.ApplicationReachability(context.Background(), &ApplicationReachabilityRequest{SchemaVersion: "1"}); err == nil {
		t.Fatal("ApplicationReachability on 401: no error")
	}
}

func TestApplicationWireRequest_SlimsAndRoundTripsWithoutMutation(t *testing.T) {
	origLoc := &graphfrag.GraphFragmentSourceLoc{FilePath: "cmd/app/main.go", Line: 12}
	origEntry := &graphfrag.GraphFragmentCallSite{
		Line: 12,
		Parameters: []graphfrag.GraphFragmentParameter{{
			ParameterIndex: 0,
			ResolvedValue:  "SHA-256",
			SourceNodes: []graphfrag.GraphFragmentSourceNode{{
				Type:     "VALUE",
				Value:    "SHA-256",
				Location: origLoc,
			}},
		}},
	}
	req := &ApplicationReachabilityRequest{
		SchemaVersion: ApplicationReachabilitySchemaVersion,
		Dependencies: []ApplicationDependency{
			{Purl: "pkg:golang/example.com/dep", Version: "v1.0.0", Direct: true},
		},
		CallSites: &graphfrag.GraphFragmentExport{
			SchemaVersion: graphfrag.SchemaVersion,
			ScanMetadata:  graphfrag.GraphFragmentScanMetadata{Ecosystem: "go"},
			Functions: []graphfrag.GraphFragmentFunction{
				{
					Key:                "example.com/app.(*Svc).Run",
					FunctionName:       "example.com/app.*Svc.Run",
					CanonicalSignature: "example.com/app.*Svc.Run()",
					ErasedSignature:    "example.com/app.*Svc.Run()",
					Package:            "example.com/app",
					Type:               "*Svc",
					Name:               "Run",
					FilePath:           "cmd/app/main.go",
					DisplaySymbol:      "example.com/app.*Svc.Run",
					ParameterNames:     []string{"ctx"},
					ReturnSources:      []graphfrag.GraphFragmentRawSource{{Type: "VALUE", Value: "nil"}},
				},
				{
					Key:      "example.com/app.onlySync",
					FilePath: "cmd/app/sync.go",
				},
			},
			ExternalCalls: []graphfrag.GraphFragmentExternal{
				{
					CallerKey:          "example.com/app.(*Svc).Run",
					TargetKey:          "example.com/dep.(*Client).Sign",
					TargetFunctionName: "example.com/dep.*Client.Sign",
					Resolution:         string(graphfrag.ResolutionExact),
					Line:               12,
					EntryCall:          origEntry,
				},
				{
					// Duplicate site (expanded dispatch) shares entry_call on wire.
					CallerKey:          "example.com/app.(*Svc).Run",
					TargetKey:          "example.com/dep.(*AltClient).Sign",
					TargetFunctionName: "example.com/dep.*AltClient.Sign",
					Resolution:         string(graphfrag.ResolutionExact),
					Line:               12,
					EntryCall:          origEntry,
				},
				{
					CallerKey:          "example.com/app.onlySync",
					TargetKey:          "sync.(*Mutex).Lock",
					TargetFunctionName: "sync.*Mutex.Lock",
					Resolution:         string(graphfrag.ResolutionExact),
					Line:               20,
					EntryCall:          &graphfrag.GraphFragmentCallSite{Line: 20},
				},
				{
					// Stdlib callback call must be kept.
					CallerKey:  "example.com/app.(*Svc).Run",
					TargetKey:  "fmt.Sprintf",
					Resolution: string(graphfrag.ResolutionExact),
					Line:       15,
					EntryCall:  &graphfrag.GraphFragmentCallSite{Line: 15},
				},
			},
		},
	}

	wire := applicationWireRequest(req)
	// Caller's graph must not be mutated.
	if origLoc.FilePath != "cmd/app/main.go" || len(req.CallSites.Functions[0].ReturnSources) != 1 || len(req.CallSites.ExternalCalls) != 4 {
		t.Fatalf("applicationWireRequest mutated input request")
	}
	if len(wire.CallSites.ExternalCalls) != 4 {
		t.Fatalf("external calls = %d, want 4 (lossless projection keeps all calls)", len(wire.CallSites.ExternalCalls))
	}
	if len(wire.CallSites.Functions) != 2 {
		t.Fatalf("functions = %d, want 2", len(wire.CallSites.Functions))
	}
	if wire.CallSites.ExternalCalls[2].EntryCall != nil || wire.CallSites.ExternalCalls[3].EntryCall != nil {
		t.Fatalf("expected parameterless entry_call envelopes to be omitted on wire")
	}
	if !wire.CallSites.ScanMetadata.DerivedFunctionNames || !wire.CallSites.ScanMetadata.DerivedTargetNames ||
		!wire.CallSites.ScanMetadata.ImplicitSourceFiles || !wire.CallSites.ScanMetadata.SharedEntryCalls {
		t.Fatalf("expected lossless elision flags set, got %+v", wire.CallSites.ScanMetadata)
	}

	// JSON round-trip + RestoreElided must recover names, file paths and shared entry_call.
	data, err := json.Marshal(wire.CallSites)
	if err != nil {
		t.Fatalf("marshal wire call_sites: %v", err)
	}
	var decoded graphfrag.GraphFragmentExport
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("unmarshal wire call_sites: %v", err)
	}
	decoded.RestoreElided()
	if decoded.Functions[0].FunctionName != "example.com/app.*Svc.Run" || decoded.Functions[0].DisplaySymbol != "example.com/app.*Svc.Run" {
		t.Fatalf("restored function names = %+v", decoded.Functions[0])
	}
	if decoded.ExternalCalls[1].EntryCall == nil || len(decoded.ExternalCalls[1].EntryCall.Parameters) != 1 ||
		decoded.ExternalCalls[1].EntryCall.Parameters[0].SourceNodes[0].Location.FilePath != "cmd/app/main.go" {
		t.Fatalf("restored shared entry_call = %+v", decoded.ExternalCalls[1].EntryCall)
	}
}

// withoutGzip answers a gzip request as a server that does not take gzip does:
// 400, as its body is not JSON.
func withoutGzip(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Content-Encoding") != "" {
			http.Error(w, "invalid JSON body", http.StatusBadRequest)
			return
		}
		next(w, r)
	}
}

// packedRequest is a request of n calls, each from its own function, with one
// Python dependency. It takes a few hundred bytes per call, less than a tenth
// of it as gzip.
func packedRequest(n int) *ApplicationReachabilityRequest {
	sites := &graphfrag.GraphFragmentExport{SchemaVersion: graphfrag.SchemaVersion}
	for i := range n {
		caller := fmt.Sprintf("app.module.with_a_long_enough_name.function_%d", i)
		sites.Functions = append(sites.Functions, graphfrag.GraphFragmentFunction{Key: caller, FilePath: "app/module/with_a_long_enough_name.py"})
		sites.ExternalCalls = append(sites.ExternalCalls, graphfrag.GraphFragmentExternal{
			CallerKey: caller, TargetKey: "cryptography.hazmat.primitives.hashes.MD5", Resolution: string(graphfrag.ResolutionExact),
		})
	}
	return &ApplicationReachabilityRequest{
		SchemaVersion: ApplicationReachabilitySchemaVersion,
		Dependencies:  []ApplicationDependency{{Purl: "pkg:pypi/cryptography", Version: "42.0.0", Direct: true}},
		CallSites:     sites,
	}
}

// A request over the byte budget goes once, as gzip, with every call in it. A
// server that does not take gzip gets the uncompressed batches, and is asked
// with gzip only once. Batches of a gzip request over the call limit are gzip too.
func TestApplicationReachability_GzipOverByteBudget(t *testing.T) {
	const calls = 200
	for _, tc := range []struct {
		name       string
		gzipStatus int // what the server answers a gzip request
		maxCalls   int
		gzips      int
		plains     bool
	}{
		{name: "one gzip request", gzipStatus: http.StatusOK, gzips: 1},
		{name: "over the call limit", gzipStatus: http.StatusOK, maxCalls: calls / 2, gzips: 2},
		{name: "server reads gzip as JSON", gzipStatus: http.StatusBadRequest, gzips: 1, plains: true},
		{name: "server refuses the encoding", gzipStatus: http.StatusUnsupportedMediaType, gzips: 1, plains: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const maxBytes = 8000
			gzips, plains := 0, 0
			seen := map[string]int{}
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.ContentLength > maxBytes {
					t.Errorf("a body of %d bytes, over the limit", r.ContentLength)
				}
				var body io.Reader = r.Body
				if r.Header.Get("Content-Encoding") == "gzip" {
					gzips++
					if tc.gzipStatus != http.StatusOK {
						http.Error(w, "no", tc.gzipStatus)
						return
					}
					zr, err := gzip.NewReader(r.Body)
					if err != nil {
						t.Errorf("gzip body: %v", err)
						return
					}
					body = zr
				} else {
					plains++
				}
				var req ApplicationReachabilityRequest
				if err := json.NewDecoder(body).Decode(&req); err != nil {
					t.Errorf("request: %v", err)
					return
				}
				for i := range req.CallSites.ExternalCalls {
					seen[req.CallSites.ExternalCalls[i].CallerKey]++
				}
				_, _ = w.Write([]byte(readyApplicationResponse))
			}))
			defer srv.Close()
			client := NewClientWithHTTPClient(srv.URL, "test-key", srv.Client(), WithAllowHTTP(true))
			client.maxApplicationRequestBytes = maxBytes
			client.maxApplicationCallSites = tc.maxCalls

			answer, err := client.ApplicationReachability(context.Background(), packedRequest(calls))
			if err != nil {
				t.Fatalf("ApplicationReachability: %v", err)
			}
			if gzips != tc.gzips || (plains > 1) != tc.plains || (!tc.plains && plains != 0) {
				t.Errorf("%d gzip and %d uncompressed requests, want %d gzip, uncompressed batches: %v", gzips, plains, tc.gzips, tc.plains)
			}
			if len(seen) != calls {
				t.Errorf("the server saw the calls of %d functions, want %d", len(seen), calls)
			}
			if answer.InfoCode != "READY" || answer.RequestBytes == 0 {
				t.Errorf("answer = %s, %d bytes sent", answer.InfoCode, answer.RequestBytes)
			}
		})
	}
}

func TestApplicationReachability_SplitsOn413AndMergesVerdicts(t *testing.T) {
	requests := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		var req ApplicationReachabilityRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		// Reject any batch with more than 1 call with HTTP 413 to exercise reactive splitting.
		if len(req.CallSites.ExternalCalls) > 1 {
			http.Error(w, "Request body too large", http.StatusRequestEntityTooLarge)
			return
		}
		caller := req.CallSites.ExternalCalls[0].CallerKey
		verdict := "unreachable"
		chains := ""
		if caller == "app.callsMD5" {
			verdict = "reachable"
			chains = `, "call_chains": [[{"function_key": "app.callsMD5"}]]`
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"schema_version": "1",
			"info_code": "READY",
			"dependencies": [{
				"purl": "pkg:golang/example.com/dep",
				"version": "v1.0.0",
				"direct": true,
				"info_code": "READY",
				"findings": [{
					"file_path": "example.com/dep@v1.0.0/hash.go",
					"language": "go",
					"cryptographic_assets": [{
						"finding_id": "f1",
						"start_line": 10,
						"end_line": 10,
						"match": "md5.New()",
						"rules": [{"id": "go.md5"}],
						"reachability": "` + verdict + `"` + chains + `
					}]
				}]
			}]
		}`))
	}))
	defer srv.Close()

	client := NewClientWithHTTPClient(srv.URL, "test-key", srv.Client(), WithAllowHTTP(true))
	req := &ApplicationReachabilityRequest{
		SchemaVersion: ApplicationReachabilitySchemaVersion,
		Dependencies:  []ApplicationDependency{{Purl: "pkg:golang/example.com/dep", Version: "v1.0.0", Direct: true}},
		CallSites: &graphfrag.GraphFragmentExport{
			SchemaVersion: graphfrag.SchemaVersion,
			Functions: []graphfrag.GraphFragmentFunction{
				{Key: "app.other"},
				{Key: "app.callsMD5"},
			},
			ExternalCalls: []graphfrag.GraphFragmentExternal{
				{CallerKey: "app.other", TargetKey: "example.com/dep.Other", Resolution: string(graphfrag.ResolutionExact)},
				{CallerKey: "app.callsMD5", TargetKey: "example.com/dep.Hash", Resolution: string(graphfrag.ResolutionExact)},
			},
		},
	}

	answer, err := client.ApplicationReachability(context.Background(), req)
	if err != nil {
		t.Fatalf("ApplicationReachability: %v", err)
	}
	if requests != 3 { // 1 rejected with 413 + 2 split batches
		t.Errorf("requests = %d, want 3", requests)
	}
	if answer.Summary.Reachable != 1 || answer.Summary.Unreachable != 0 {
		t.Fatalf("merged summary = %+v, want 1 reachable", answer.Summary)
	}
	asset := answer.Dependencies[0].Findings[0].CryptographicAssets[0]
	if asset.Reachability != "reachable" || len(asset.CallChains) == 0 {
		t.Fatalf("merged asset = %+v, want reachable with call_chains", asset)
	}
}

func TestApplicationReachability_ProactiveSplitOverByteBudget(t *testing.T) {
	requests := 0
	srv := httptest.NewServer(withoutGzip(func(w http.ResponseWriter, _ *http.Request) {
		requests++
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(readyApplicationResponse))
	}))
	defer srv.Close()

	client := NewClientWithHTTPClient(srv.URL, "test-key", srv.Client(), WithAllowHTTP(true))
	client.maxApplicationRequestBytes = 400 // tiny budget forces proactive batching
	req := &ApplicationReachabilityRequest{
		SchemaVersion: ApplicationReachabilitySchemaVersion,
		Dependencies:  []ApplicationDependency{{Purl: "pkg:maven/commons-codec/commons-codec", Version: "1.17.0", Direct: true}},
		CallSites: &graphfrag.GraphFragmentExport{
			SchemaVersion: graphfrag.SchemaVersion,
			Functions: []graphfrag.GraphFragmentFunction{
				{Key: "app.a"},
				{Key: "app.b"},
				{Key: "app.c"},
			},
			ExternalCalls: []graphfrag.GraphFragmentExternal{
				{CallerKey: "app.a", TargetKey: "org.apache.commons.codec.digest.DigestUtils.md5#1", Resolution: string(graphfrag.ResolutionExact)},
				{CallerKey: "app.b", TargetKey: "org.apache.commons.codec.digest.DigestUtils.sha1#1", Resolution: string(graphfrag.ResolutionExact)},
				{CallerKey: "app.c", TargetKey: "org.apache.commons.codec.digest.DigestUtils.sha256#1", Resolution: string(graphfrag.ResolutionExact)},
			},
		},
	}

	answer, err := client.ApplicationReachability(context.Background(), req)
	if err != nil {
		t.Fatalf("ApplicationReachability: %v", err)
	}
	if requests < 2 {
		t.Errorf("requests = %d, want >= 2 proactive batches", requests)
	}
	if answer.Summary.Reachable != 1 || answer.Summary.Unknown != 1 {
		t.Errorf("summary = %+v, want 1 reachable / 1 unknown", answer.Summary)
	}
}

func TestApplicationReachability_FailsFastWhenFixedOverheadExceedsLimit(t *testing.T) {
	requests := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests++
		http.Error(w, "Request body too large", http.StatusRequestEntityTooLarge)
	}))
	defer srv.Close()

	// Many dependencies dominate payload size; call sites are tiny.
	deps := make([]ApplicationDependency, 40)
	for i := range deps {
		deps[i] = ApplicationDependency{
			Purl:    "pkg:golang/example.com/very-long-dependency-module-name-" + string(rune('a'+i%26)) + "/" + string(rune('a'+(i/26)%26)),
			Version: "v1.2.3",
			Direct:  true,
		}
	}
	client := NewClientWithHTTPClient(srv.URL, "test-key", srv.Client(), WithAllowHTTP(true))
	req := &ApplicationReachabilityRequest{
		SchemaVersion: ApplicationReachabilitySchemaVersion,
		Dependencies:  deps,
		CallSites: &graphfrag.GraphFragmentExport{
			SchemaVersion: graphfrag.SchemaVersion,
			ExternalCalls: []graphfrag.GraphFragmentExternal{
				{CallerKey: "a", TargetKey: "b", Resolution: string(graphfrag.ResolutionExact)},
				{CallerKey: "c", TargetKey: "d", Resolution: string(graphfrag.ResolutionExact)},
			},
		},
	}

	if _, err := client.ApplicationReachability(context.Background(), req); err == nil {
		t.Fatal("expected HTTP 413 error")
	}
	if requests != 1 {
		t.Errorf("requests = %d, want 1 (should fail fast without splitting when fixed overhead dominates)", requests)
	}
}

func TestApplicationReachability_MixedBatchInfoCodePreservesNonReady(t *testing.T) {
	batch := 0
	srv := httptest.NewServer(withoutGzip(func(w http.ResponseWriter, _ *http.Request) {
		batch++
		w.Header().Set("Content-Type", "application/json")
		if batch == 1 {
			_, _ = w.Write([]byte(`{
				"schema_version": "1",
				"info_code": "PROCESSING",
				"info_message": "still mining",
				"dependencies": [{
					"purl": "pkg:golang/example.com/dep",
					"version": "v1.0.0",
					"direct": true,
					"info_code": "PROCESSING",
					"info_message": "still mining"
				}]
			}`))
			return
		}
		_, _ = w.Write([]byte(`{
			"schema_version": "1",
			"info_code": "READY",
			"dependencies": [{
				"purl": "pkg:golang/example.com/dep",
				"version": "v1.0.0",
				"direct": true,
				"info_code": "READY",
				"findings": [{
					"file_path": "example.com/dep@v1.0.0/hash.go",
					"language": "go",
					"cryptographic_assets": [{
						"finding_id": "f1",
						"start_line": 10,
						"end_line": 10,
						"match": "md5.New()",
						"rules": [{"id": "go.md5"}],
						"reachability": "unreachable"
					}]
				}]
			}]
		}`))
	}))
	defer srv.Close()

	client := NewClientWithHTTPClient(srv.URL, "test-key", srv.Client(), WithAllowHTTP(true))
	client.maxApplicationRequestBytes = 400
	req := &ApplicationReachabilityRequest{
		SchemaVersion: ApplicationReachabilitySchemaVersion,
		Dependencies:  []ApplicationDependency{{Purl: "pkg:golang/example.com/dep", Version: "v1.0.0", Direct: true}},
		CallSites: &graphfrag.GraphFragmentExport{
			SchemaVersion: graphfrag.SchemaVersion,
			Functions: []graphfrag.GraphFragmentFunction{
				{Key: "app.veryLongCallerNameOneForBatchSplit"},
				{Key: "app.veryLongCallerNameTwoForBatchSplit"},
			},
			ExternalCalls: []graphfrag.GraphFragmentExternal{
				{CallerKey: "app.veryLongCallerNameOneForBatchSplit", TargetKey: "example.com/dep.FirstLongFunctionName", Resolution: string(graphfrag.ResolutionExact)},
				{CallerKey: "app.veryLongCallerNameTwoForBatchSplit", TargetKey: "example.com/dep.SecondLongFunctionName", Resolution: string(graphfrag.ResolutionExact)},
			},
		},
	}

	answer, err := client.ApplicationReachability(context.Background(), req)
	if err != nil {
		t.Fatalf("ApplicationReachability: %v", err)
	}
	if answer.InfoCode != "PROCESSING" {
		t.Errorf("merged envelope InfoCode = %q, want PROCESSING", answer.InfoCode)
	}
	if len(answer.Dependencies) != 1 || answer.Dependencies[0].InfoCode != "PROCESSING" {
		t.Fatalf("merged dependency InfoCode = %+v, want PROCESSING", answer.Dependencies)
	}
}

func TestMergeApplicationReachabilityAnswers_UnreachableInEveryBatch(t *testing.T) {
	for _, tc := range []struct{ purl, want, reason string }{
		{"pkg:pypi/pyjwt", graphfrag.ReachabilityUnknown, "search_capped"},
		{"pkg:npm/jsonwebtoken", graphfrag.ReachabilityUnknown, "search_capped"},
		{"pkg:golang/golang.org/x/crypto", graphfrag.ReachabilityUnreachable, ""},
		{"pkg:maven/a/a", graphfrag.ReachabilityUnreachable, ""},
	} {
		t.Run(tc.purl, func(t *testing.T) {
			batch := func() *ApplicationReachability {
				return &ApplicationReachability{InfoCode: componentReady, Dependencies: []ApplicationDependencyAnswer{{
					Purl: tc.purl, Version: "1", InfoCode: componentReady,
					Findings: []ApplicationFinding{{FilePath: "a", CryptographicAssets: []ApplicationAsset{
						{Reachability: graphfrag.ReachabilityUnreachable},
					}}},
				}}}
			}
			merged := mergeApplicationReachabilityAnswers([]*ApplicationReachability{batch(), batch()})
			got := merged.Dependencies[0].Findings[0].CryptographicAssets[0]
			if got.Reachability != tc.want || got.ReachabilityReason != tc.reason {
				t.Errorf("verdict = %s (%q), want %s (%q)", got.Reachability, got.ReachabilityReason, tc.want, tc.reason)
			}
			unknown := 0
			if tc.want == graphfrag.ReachabilityUnknown {
				unknown = 1
			}
			if merged.Summary.Unknown != unknown || merged.Summary.Unreachable != 1-unknown {
				t.Errorf("summary = %+v", merged.Summary)
			}
		})
	}
}
