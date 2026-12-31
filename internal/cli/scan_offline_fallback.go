// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: GPL-2.0-only

package cli

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/rs/zerolog/log"
	"github.com/scanoss/reach/perf"

	pr "github.com/scanoss/reach/cryptoreach"

	api "github.com/scanoss/crypto-finder/internal/api"
	"github.com/scanoss/crypto-finder/internal/engine"
	"github.com/scanoss/crypto-finder/internal/failure"
	"github.com/scanoss/crypto-finder/internal/utils"
)

// The offline fallback: an online dependency scan answers locally, with the
// offline path (scan_offline.go), the dependencies the SCANOSS API holds no
// reachability data for, and serves those answers as if the API had given
// them. The local answer comes from one stitch over the whole request, in
// which we mine missing dependencies, those with verdicts blocked by a
// missing graph, and their ancestors. For dependencies with API data only
// the blocked verdicts can change.

var scanNoOfflineFallback bool

func init() {
	scanCmd.Flags().BoolVar(&scanNoOfflineFallback, "no-offline-fallback", false,
		"With --scan-dependencies (online): disable local analysis when the API has no reachability data for a dependency or the whole request")
}

// offlineAnswerer answers locally the request's dependencies pinned under
// purls, as offlineReachability does.
type offlineAnswerer func(ctx context.Context, purls []string) (*api.ApplicationReachability, error)

// dependencyAnsweredOffline names a dependency the offline fallback
// answered, in the dependencies phase details.
type dependencyAnsweredOffline struct {
	PURL    string `json:"purl"`
	Version string `json:"version"`
}

// offlineFallbackReport is what the fallback did: whether it ran, the
// dependencies it answered, and why it could not answer the others, keyed by
// fallbackKey.
type offlineFallbackReport struct {
	ran      bool
	answered []dependencyAnsweredOffline
	failed   map[string]string
}

// fallbackKey keys a dependency by its canonical versionless purl and its
// version, so the API's answer and the local one meet on the same key.
func fallbackKey(purl, version string) string {
	if p, err := pr.ParsePurl(purl); err == nil {
		p.Version = ""
		purl = p.String()
	}
	return purl + "@" + version
}

// onlineReachability asks the API for the request's reachability and, when
// local is set, answers locally the dependencies it holds no data for. With
// local nil the answer is the API's, untouched, and the report nil.
func onlineReachability(ctx context.Context, client *api.Client, request *api.ApplicationReachabilityRequest, local offlineAnswerer) (*api.ApplicationReachability, *offlineFallbackReport, error) {
	requestSpan := perf.Start("dependencies.reachability_request")
	answer, err := client.ApplicationReachability(ctx, request)
	requestSpan.End()
	if err != nil {
		return nil, nil, failure.WrapUnknown(err, failure.CodeDependencyResolutionFailed, failure.StageDependency, "application reachability request failed")
	}
	if local == nil {
		return answer, nil, nil
	}
	if answer.InfoCode == string(pr.InfoNoInfo) && len(answer.Dependencies) == 0 && len(request.Dependencies) > 0 {
		return recoverMissingEnvelope(ctx, request.Dependencies, answer, local)
	}
	return answer, fillWithoutDataOffline(ctx, answer, local), nil
}

// A request-level NO_INFO has no rows for the per-dependency fallback
// to visit. Treat each requested pin as missing, keeping the service's
// original status and byte counts. Commit the rows only if the local path
// answered at least one pin, so a failed scan stays a failure.
func recoverMissingEnvelope(ctx context.Context, pins []api.ApplicationDependency, answer *api.ApplicationReachability, local offlineAnswerer) (*api.ApplicationReachability, *offlineFallbackReport, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, failure.WrapUnknown(err, failure.CodeDependencyResolutionFailed, failure.StageDependency, "application reachability fallback")
	}
	candidate := *answer
	candidate.Dependencies = make([]api.ApplicationDependencyAnswer, len(pins))
	for i, pin := range pins {
		candidate.Dependencies[i] = api.ApplicationDependencyAnswer{
			Purl: pin.Purl, Version: pin.Version, Direct: pin.Direct, InfoCode: answer.InfoCode,
		}
	}
	report := fillWithoutDataOffline(ctx, &candidate, local)
	if len(report.answered) == 0 {
		return answer, report, nil
	}
	return &candidate, report, nil
}

// fallbackReserveMax caps the time fallbackContext keeps back for the rest of
// the scan: the next plans' API requests, the merge and the report.
const fallbackReserveMax = 2 * time.Minute

// fallbackContext bounds the offline fallback so it ends before the scan's
// own --timeout deadline, keeping a fifth of the time left (at most
// fallbackReserveMax) for the rest of the scan. A fallback that runs out of
// time then fails alone, and the scan still reports.
func fallbackContext(ctx context.Context) (context.Context, context.CancelFunc) {
	deadline, ok := ctx.Deadline()
	if !ok {
		return context.WithCancel(ctx)
	}
	remaining := time.Until(deadline)
	return context.WithTimeout(ctx, remaining-min(remaining/5, fallbackReserveMax))
}

// fillWithoutDataOffline answers with local the dependencies answer holds
// without data and puts each local answer that has data in place of the
// API's. A dependency the local path cannot answer either keeps the API's
// answer, and the report says why; a failed local path fails no scan.
func fillWithoutDataOffline(ctx context.Context, answer *api.ApplicationReachability, local offlineAnswerer) *offlineFallbackReport {
	report := &offlineFallbackReport{failed: map[string]string{}}
	var purls []string
	without := map[string]int{}
	for i, dep := range answer.Dependencies {
		if dep.InfoCode == string(pr.InfoReady) {
			continue
		}
		purls = append(purls, dep.Purl)
		without[fallbackKey(dep.Purl, dep.Version)] = i
	}
	if len(purls) == 0 {
		return report
	}
	blocked := make(map[string]int)
	for i, dep := range answer.Dependencies {
		if dep.InfoCode == string(pr.InfoReady) && hasBlockedVerdict(dep.Findings) {
			blocked[fallbackKey(dep.Purl, dep.Version)] = i
			purls = append(purls, dep.Purl)
		}
	}
	report.ran = true
	log.Info().Int("dependencies", len(without)).Msg("The SCANOSS API holds no reachability data for some dependencies; answering them offline")
	span := perf.Start("dependencies.offline_fallback")
	fctx, cancel := fallbackContext(ctx)
	localAnswer, err := local(fctx, purls)
	cancel()
	span.End()
	if err != nil {
		why := fmt.Sprintf("offline fallback failed: %v", err)
		if errors.Is(err, context.DeadlineExceeded) {
			why = fmt.Sprintf("offline fallback stopped: the scan's --timeout (%s) ran out while mining: %v", scanTimeout, err)
		}
		for key := range without {
			report.failed[key] = why
		}
	} else {
		report.answered = takeLocalAnswers(answer, localAnswer, without, report.failed)
		mergeBlockedVerdicts(answer, localAnswer, blocked)
	}
	for _, dep := range answer.Dependencies {
		if why, ok := report.failed[fallbackKey(dep.Purl, dep.Version)]; ok {
			log.Warn().Str("dependency", dep.Purl+"@"+dep.Version).Str("reason", why).Msg("Offline fallback: the dependency stays without reachability data")
		}
	}
	return report
}

func mergeBlockedVerdicts(answer, localAnswer *api.ApplicationReachability, blocked map[string]int) {
	for _, dep := range localAnswer.Dependencies {
		if i, ok := blocked[fallbackKey(dep.Purl, dep.Version)]; ok && dep.InfoCode == string(pr.InfoReady) {
			repairBlockedVerdicts(&answer.Dependencies[i], dep)
		}
	}
	answer.Summary = api.ApplicationReachabilitySummary{}
	for _, dep := range answer.Dependencies {
		answer.Summary.Reachable += dep.Summary.Reachable
		answer.Summary.Unreachable += dep.Summary.Unreachable
		answer.Summary.Unknown += dep.Summary.Unknown
	}
}

func hasBlockedVerdict(files []api.ApplicationFinding) bool {
	for _, file := range files {
		for i := range file.CryptographicAssets {
			if blockedVerdict(&file.CryptographicAssets[i]) {
				return true
			}
		}
	}
	return false
}

func blockedVerdict(a *api.ApplicationAsset) bool {
	return a.Reachability == pr.VerdictUnknown && a.ReachabilityReason == pr.ReasonDependencyWithoutGraph
}

// The same pinned source can have different module prefixes (and therefore
// different finding IDs) on the server and locally. Keep the full relative
// path and distinguish operations and conditioned variants at the same site.
type fallbackSite struct {
	path, rule, value, match   string
	line, endLine, col, endCol int
}

func fallbackPath(dep api.ApplicationDependencyAnswer, file api.ApplicationFinding) string {
	module := pr.PurlToModule(dep.Purl)
	if file.DependencyInfo != nil && file.DependencyInfo.Module != "" {
		module = file.DependencyInfo.Module
	}
	suffix := "@" + dep.Version + "/"
	path := strings.TrimPrefix(file.FilePath, module+suffix)
	// A stored Go report may already carry a hostless module prefix
	// underneath the one added when serving it. Go URLs normalize case.
	if strings.HasPrefix(dep.Purl, "pkg:golang/") {
		if host, rest, ok := strings.Cut(pr.PurlToModule(dep.Purl), "/"); ok && strings.Contains(host, ".") {
			path = strings.TrimPrefix(path, rest+suffix)
		}
	}
	return path
}

func visitFallbackSites(dep api.ApplicationDependencyAnswer, visit func(fallbackSite, *api.ApplicationAsset)) {
	for _, file := range dep.Findings {
		path := fallbackPath(dep, file)
		for i := range file.CryptographicAssets {
			a := &file.CryptographicAssets[i]
			v := a.Asset
			if path == "" || v.StartLine == 0 || len(v.Rules) != 1 || v.Rules[0].ID == "" {
				continue
			}
			visit(fallbackSite{path, v.Rules[0].ID, v.ConditionedValue, v.Match, v.StartLine, v.EndLine, v.StartCol, v.EndCol}, a)
		}
	}
}

func repairBlockedVerdicts(server *api.ApplicationDependencyAnswer, local api.ApplicationDependencyAnswer) {
	sites := map[fallbackSite]*api.ApplicationAsset{}
	visitFallbackSites(local, func(site fallbackSite, a *api.ApplicationAsset) {
		if _, duplicate := sites[site]; duplicate {
			a = nil
		}
		sites[site] = a
	})
	visitFallbackSites(*server, func(site fallbackSite, a *api.ApplicationAsset) {
		v := sites[site]
		if !blockedVerdict(a) || v == nil {
			return
		}
		// The local stitch also reports unknown if a missing ancestor
		// could hide a route. Never infer a negative from an absent site.
		switch v.Reachability {
		case pr.VerdictReachable:
			server.Summary.Reachable++
		case pr.VerdictUnreachable:
			server.Summary.Unreachable++
		default:
			return
		}
		server.Summary.Unknown--
		a.Reachability, a.ReachabilityReason = v.Reachability, ""
		a.Analysis, a.CallChains = v.Analysis, v.CallChains
	})
}

// takeLocalAnswers puts in answer, in place of the API's, each local answer
// with data for a dependency of without (keyed by fallbackKey, valued by its
// index in answer), and returns those dependencies. Each other dependency of
// without goes into failed, with the local answer's message.
func takeLocalAnswers(answer, localAnswer *api.ApplicationReachability, without map[string]int, failed map[string]string) []dependencyAnsweredOffline {
	answered := make([]dependencyAnsweredOffline, 0, len(without))
	for key := range without {
		failed[key] = "offline fallback: no local data for this dependency"
	}
	for _, dep := range localAnswer.Dependencies {
		key := fallbackKey(dep.Purl, dep.Version)
		i, ok := without[key]
		switch {
		case !ok:
			continue
		case dep.InfoCode != string(pr.InfoReady):
			if dep.InfoMessage != "" {
				failed[key] = dep.InfoMessage
			}
			continue
		}
		delete(failed, key)
		apiDep := answer.Dependencies[i]
		dep.Purl, dep.Direct = apiDep.Purl, apiDep.Direct
		answer.Dependencies[i] = dep
		answered = append(answered, dependencyAnsweredOffline{PURL: dep.Purl, Version: dep.Version})
	}
	return answered
}

// fallbackMineKeys are the plan's dependencies the fallback mines, in plan
// order: those pinned under purls and every dependency that leads to one of
// them in the request's dependency edges. A route from the project into a
// dependency without data through one the API answered then runs through a
// mined graph.
func fallbackMineKeys(plan *pr.Plan, purls []string) []pr.ComponentKey {
	edges, _ := plan.RequestEdges()
	parents := map[pr.ComponentKey][]pr.ComponentKey{}
	for parent, children := range edges {
		for _, child := range children {
			parents[child] = append(parents[child], parent)
		}
	}
	mine := map[pr.ComponentKey]bool{}
	var stack []pr.ComponentKey
	for _, purl := range purls {
		if key, ok := plan.Pins.Key(purl); ok && !mine[key] {
			mine[key] = true
			stack = append(stack, key)
		}
	}
	for len(stack) > 0 {
		key := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		for _, parent := range parents[key] {
			if !mine[parent] {
				mine[parent] = true
				stack = append(stack, parent)
			}
		}
	}
	return slices.DeleteFunc(slices.Clone(plan.Keys), func(k pr.ComponentKey) bool { return !mine[k] })
}

// markOfflineFallbackFailures names, on each dependency without data, why
// the offline fallback could not answer it either.
func markOfflineFallbackFailures(outcome *engine.ApplicationReachabilityOutcome, report *offlineFallbackReport) {
	if report == nil {
		return
	}
	for i := range outcome.DependenciesWithout {
		w := &outcome.DependenciesWithout[i]
		if w.Reason != engine.DependencyWithoutReachabilityData {
			continue
		}
		if why, ok := report.failed[fallbackKey(w.PURL, w.Version)]; ok {
			w.OfflineFallback = why
		}
	}
}

// addOfflineFallbackDetails adds to the dependencies phase details which
// dependencies the API answered and which the offline fallback did. The
// keys are added whenever the fallback is on, so a consumer reads them on
// every online scan that allows it.
func addOfflineFallbackDetails(details map[string]any, report *offlineFallbackReport) {
	if report == nil {
		return
	}
	answered := report.answered
	if answered == nil {
		answered = []dependencyAnsweredOffline{}
	}
	scanned := utils.AsOr[int](details["deps_scanned"])
	details["deps_answered_online"] = scanned - len(answered)
	details["deps_answered_offline"] = len(answered)
	details["deps_answered_offline_list"] = answered
}

// newOnlineClient is the API client of the one application reachability
// request.
func newOnlineClient(url, key string, allowHTTP bool) *api.Client {
	return api.NewClientWithHTTPClient(url, key, &http.Client{Timeout: applicationReachabilityTimeout}, api.WithAllowHTTP(allowHTTP))
}
