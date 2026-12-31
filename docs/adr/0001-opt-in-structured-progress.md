# Make structured progress output opt-in

## Decision

Issue #237 needs machine-readable scan lifecycle events without changing existing CLI output for current consumers. Structured progress is explicitly enabled by `--progress` and remains disabled by default. When enabled, progress events are newline-delimited JSON on stderr, human-readable logs are suppressed, and stdout/`--output` remain dedicated to findings. Progress mode selects the existing structured JSON error payload for both preflight and terminal failures. `--error-format=json` remains accepted as a no-op; `--error-format=text` is incompatible with progress mode and rejected during preflight.

Each event uses this versioned envelope:

```json
{
  "event": "scan_progress",
  "schema_version": "1",
  "phase": "detection",
  "status": "started",
  "parent_phase": "scan"
}
```

`status` is one of `started`, `completed`, `failed`, `canceled`, or `skipped`. `parent_phase`, `details`, and `duration_ms` are optional. `duration_ms` is an integer elapsed wall-clock duration and appears only on terminal statuses (`completed`, `failed`, or `canceled`). Events are written as complete JSONL records immediately at each transition, without buffering or reordering.

The v1 envelope is published as a JSON Schema and validated in tests. Additive optional fields remain within v1; breaking changes require a schema-version bump. Skip reasons are an open set within a schema version: a new reason may be added without a version bump, and a consumer must treat an unrecognized reason as "skipped, reason unrecognized" rather than as an invalid event, so a consumer validating against a vendored copy of the schema must not reject the event on the reason value alone. Phase names are an open set on the same terms: a new pass may be reported under a new phase name without a version bump, and a consumer must treat an unrecognized phase as a lifecycle it does not track. V1 reports lifecycle transitions, measured durations, dependency aggregate counts with the dependencies the scan did not observe completely, the primary scan's incomplete-file count, and stable skip reasons only. It does not report percentages, estimates, per-file progress, or worker-level progress.

Progress begins only after CLI preflight validation succeeds, so invalid input produces the structured JSON error without a misleading scan event. Phase names and ordering follow the actual scan pipeline rather than inventing a fixed sequence:

- `scan` is the overall lifecycle phase.
- `rules` covers rule loading, filtering, and validation.
- `detection` covers language detection, scanner setup/execution, and result processing.
- `dependencies` is optional. Dependency callgraph work is nested with `parent_phase: "dependencies"`.
- `export` is optional. Export-only callgraph work is nested with `parent_phase: "export"`.
- `callgraph` is reported only when callgraph work actually runs.
- `entry_points` and `conditioned_findings` join the ruleset onto the call graph and are reported only when a call graph exists and the rule set loads. `finding_ids` is reported only when an export is requested. `occurrence_keys` (source anchors and occurrence keys, which can build source-only call graphs) and `oid_projection` (exact OID preparation of the report) run on every scan. These five passes are children of `export` when an export built its own call graph, because they then run inside it, and children of `scan` otherwise.
- `output` writes the findings report to stdout or `--output` and is a child of `scan`.

Apart from `rules`, which runs inside `detection`, the direct children of `scan` run one after another, so their durations add up to the scan's wall time less the untimed glue between them.

Optional `dependencies` and `export` phases emit `skipped` with `details.reason: "not_requested"` when their work is not requested. A requested dependency phase that cannot run emits `skipped` with one of `ecosystem_unknown`, `resolver_unavailable`, `parser_unavailable`, `callgraph_unavailable`, or `manifest_absent`, preserving the current warn-and-continue behavior; `manifest_absent` is the case where the ecosystem is known but neither the scan target nor any module directory discovered below it carries a manifest that ecosystem's resolver can read. A requested phase that resolves no dependencies completes with zero-valued counts. Child phases close before their parents, and concurrent dependency workers are represented only by aggregate dependency counts.

For a completed aggregate dependency phase, `details` contains these non-negative integer fields: `deps_scanned`, `deps_skipped`, `deps_failed`, `deps_incomplete`, `deps_with_findings`, and `total_dep_findings`, and the lists `deps_skipped_list`, `deps_failed_list` and `deps_incomplete_list`, which name the dependencies behind the matching counts. Each list is as long as its count, sorted by module, version and purl, and written empty when the count is zero. An entry carries `module`, `version`, a `reason` (`no_local_source`, `scan_failed` or `time_or_memory_limit`, an open set like skip reasons), the `purl` the dependency's findings carry in `dependency_info.purl` when the module has a package URL form, and on a failed scan the failure `error_code` when the error has one. The lists were added within v1, so a consumer must read an absent list as not reported. One `dependencies` phase covers every ecosystem it resolves: with `--dep-ecosystem auto` that is every ecosystem whose resolver can read the target, each of which may repeat the nested `callgraph` events, and the counters and lists of the completed event are summed over all of them. The completed event also carries `ecosystems`, the resolved ecosystems in resolution order with the primary first, and `ecosystems_skipped`, the ecosystems the target carries something to resolve for that the phase did not resolve, sorted by ecosystem (a language the target is written in with no manifest its resolver can read and no manifest at the target, or with no resolver at all, is not listed: it had no dependencies to resolve), each an object with `ecosystem` and a skip `reason` (an open set like the phase's own skip reasons; a Node tree with a `package.json` and no `package-lock.json` beside a resolved ecosystem is `lockfile_absent`; an ecosystem resolved after the primary whose resolution or dependency scan failed is `resolution_failed`, and the scan continues). `ecosystems_skipped` is written empty when there is none; an explicit `--dep-ecosystem X` completes with `ecosystems: ["X"]` and an empty `ecosystems_skipped`. Both fields were added within v1, so a consumer must read their absence as not reported. `deps_incomplete` counts the scanned dependencies whose scan stopped at a time or memory limit in at least one file; it is a subset of `deps_scanned`, their partial findings are still reported, and they are never written to the dependency findings cache. A completed `detection` phase carries `details.files_incomplete`, the number of files the primary scan stopped analyzing at a time or memory limit. How soon such a limit fires depends on how loaded the host is, so a nonzero count means a rerun can find more. Both counts were added within v1, so a consumer must read an absent count as not reported, not as zero. For skipped phases, `details` contains the stable `reason` field. A skipped `dependencies` phase also carries `details.ecosystem`, the dependency ecosystem the reason is about (`node` for `lockfile_absent`, for example), on every reason except `ecosystem_unknown` and `not_requested`, where no ecosystem was picked. The field was added within v1, so a consumer must read an absent `ecosystem` as not reported. No free-form human `message` field is part of v1.

On failure or cancellation, child terminal events are followed by parent terminal events from the inside out, then the existing final structured JSON failure payload. Cancellation uses `status: "canceled"` and the existing `scanner_canceled` code.

## Consequences

- Existing scripts and integrations keep their current output unless they opt in.
- The progress contract must define behavior only for scans that explicitly enable it.
- Consumers can read progress without competing with findings written to stdout or `--output`.
- Progress mode is mutually exclusive with human-readable logs, preventing mixed text and JSON on stderr.
- Machine mode keeps terminal failure details in the existing failure schema instead of inventing a second error contract.
- Cancellation remains distinguishable from failure through the existing `scanner_canceled` code and a matching `canceled` progress status.
- The first event contract can evolve by schema version instead of silently changing fields.
- Aggregate dependency progress avoids coupling the public stream to the number or ordering of dependency workers.
- A `skipped` event distinguishes a phase that was not requested or unavailable from a missing progress record.
- Changing the default later would be a compatibility change, not a harmless implementation detail.

## Amendment: one dependency pipeline (2026-11-14)

The reach engine v2 replaced the local dependency pipeline with application reachability from the SCANOSS API, and OpenGrep with the cards engine; the progress contract stays at v1. A skipped `dependencies` phase now carries one of `not_requested`, `manifest_absent` (no Java build manifest, `ecosystem: java`) or `ecosystem_not_supported` (the target declares dependencies only in another ecosystem, named in `ecosystem`). A completed one counts as `deps_scanned` the dependencies the API answered for and as `deps_skipped` (with `deps_skipped_list`, reason `no_reachability_data`, `error_code` the API's info code) those it holds no data for; `deps_failed` is 0, `ecosystems` is `["java"]`, and `dep_findings_reachable`, `dep_findings_unknown`, `dep_findings_unreachable`, `request_bytes`, `response_bytes`, `request_call_site_count`, `request_function_count`, `reachability_info_code` and `reachability_info_message` describe the request and its answer. A completed `detection` phase carries `unsupported_languages` when the target holds sources in languages this version does not scan.

## Amendment: a failed ecosystem keeps the others (2026-12-01)

With several dependency ecosystems, one whose dependency scan fails (its application reachability request refused, for example) no longer fails the `dependencies` phase while another succeeds, whether it is the primary ecosystem or not. The completed event lists it in `ecosystems_skipped` with reason `resolution_failed` and, as an optional field added within v1, the failure's `error_code`; `ecosystems` lists only those that succeeded, and the counters add up only theirs. `ecosystems_skipped` is written on every completed `dependencies` event, empty when no ecosystem failed. When every ecosystem fails the phase fails as before, and a canceled or expired scan fails it at once.

An ecosystem whose request the API refuses with HTTP 413 is listed with reason `request_too_large` instead (2026-12-23), so a consumer does not report a size limit as a dependency that failed to resolve. Its `error_code` stays `dependency_resolution_failed`.

## Amendment: request-level NO_INFO (2026-12-31)

An online dependency request can return `NO_INFO` with no per-package rows. The default fallback attempts the pins locally. A completed phase counts the recovered pins in `deps_answered_offline` and preserves the original service status in `reachability_info_code` for the first ecosystem. If recovery is disabled or answers no package, a successful sibling ecosystem still reports the failed one under `ecosystems_skipped` with reason `reachability_unavailable` and error code `dependency_resolution_failed`. Skip reasons remain an open set.
