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

package scan

import (
	"path/filepath"
	"testing"

	"github.com/xeipuuv/gojsonschema"
)

func TestScanProgressSchema(t *testing.T) {
	schemaPath := filepath.Join("..", "..", "schemas", "scan-progress-schema.json")
	tests := []struct {
		name      string
		document  string
		wantValid bool
	}{
		{
			name: "scan-started",
			document: `{
				"event": "scan_progress",
				"schema_version": "1",
				"phase": "scan",
				"status": "started"
			}`,
			wantValid: true,
		},
		{
			name: "skipped-with-reason",
			document: `{
				"event": "scan_progress",
				"schema_version": "1",
				"phase": "dependencies",
				"status": "skipped",
				"parent_phase": "scan",
				"details": {"reason": "not_requested"}
			}`,
			wantValid: true,
		},
		{
			name: "skipped-dependencies-manifest-absent",
			document: `{
				"event": "scan_progress",
				"schema_version": "1",
				"phase": "dependencies",
				"status": "skipped",
				"parent_phase": "scan",
				"details": {"reason": "manifest_absent"}
			}`,
			wantValid: true,
		},
		{
			name: "skipped-export-with-reason",
			document: `{
				"event": "scan_progress",
				"schema_version": "1",
				"phase": "export",
				"status": "skipped",
				"parent_phase": "scan",
				"details": {"reason": "not_requested"}
			}`,
			wantValid: true,
		},
		{
			name: "skipped-scan-with-reason",
			document: `{
				"event": "scan_progress",
				"schema_version": "1",
				"phase": "scan",
				"status": "skipped",
				"details": {"reason": "not_requested"}
			}`,
			wantValid: false,
		},
		{
			name: "skipped-rules-with-reason",
			document: `{
				"event": "scan_progress",
				"schema_version": "1",
				"phase": "rules",
				"status": "skipped",
				"parent_phase": "scan",
				"details": {"reason": "not_requested"}
			}`,
			wantValid: false,
		},
		{
			name: "skipped-detection-with-reason",
			document: `{
				"event": "scan_progress",
				"schema_version": "1",
				"phase": "detection",
				"status": "skipped",
				"parent_phase": "scan",
				"details": {"reason": "not_requested"}
			}`,
			wantValid: false,
		},
		{
			name: "skipped-callgraph-with-reason",
			document: `{
				"event": "scan_progress",
				"schema_version": "1",
				"phase": "callgraph",
				"status": "skipped",
				"parent_phase": "dependencies",
				"details": {"reason": "not_requested"}
			}`,
			wantValid: false,
		},
		{
			name: "completed-dependencies",
			document: `{
				"event": "scan_progress",
				"schema_version": "1",
				"phase": "dependencies",
				"status": "completed",
				"parent_phase": "scan",
				"duration_ms": 1,
				"details": {
					"deps_scanned": 2,
					"deps_skipped": 0,
					"deps_failed": 0,
					"deps_with_findings": 1,
					"total_dep_findings": 3
				}
			}`,
			wantValid: true,
		},
		{
			name: "completed-pass-under-scan",
			document: `{
				"event": "scan_progress",
				"schema_version": "1",
				"phase": "occurrence_keys",
				"status": "completed",
				"parent_phase": "scan",
				"duration_ms": 1
			}`,
			wantValid: true,
		},
		{
			name: "completed-pass-under-export",
			document: `{
				"event": "scan_progress",
				"schema_version": "1",
				"phase": "entry_points",
				"status": "completed",
				"parent_phase": "export",
				"duration_ms": 1
			}`,
			wantValid: true,
		},
		{
			name: "pass-under-dependencies",
			document: `{
				"event": "scan_progress",
				"schema_version": "1",
				"phase": "conditioned_findings",
				"status": "started",
				"parent_phase": "dependencies"
			}`,
			wantValid: false,
		},
		{
			name: "pass-without-parent",
			document: `{
				"event": "scan_progress",
				"schema_version": "1",
				"phase": "oid_projection",
				"status": "started"
			}`,
			wantValid: false,
		},
		{
			name: "skipped-pass-with-reason",
			document: `{
				"event": "scan_progress",
				"schema_version": "1",
				"phase": "finding_ids",
				"status": "skipped",
				"parent_phase": "scan",
				"details": {"reason": "not_requested"}
			}`,
			wantValid: false,
		},
		{
			name: "failed-output-under-scan",
			document: `{
				"event": "scan_progress",
				"schema_version": "1",
				"phase": "output",
				"status": "failed",
				"parent_phase": "scan",
				"duration_ms": 1
			}`,
			wantValid: true,
		},
		{
			name: "output-under-export",
			document: `{
				"event": "scan_progress",
				"schema_version": "1",
				"phase": "output",
				"status": "started",
				"parent_phase": "export"
			}`,
			wantValid: false,
		},
		{
			name: "reason-on-non-skipped-event",
			document: `{
				"event": "scan_progress",
				"schema_version": "1",
				"phase": "scan",
				"status": "completed",
				"duration_ms": 1,
				"details": {"reason": "not_requested"}
			}`,
			wantValid: false,
		},
		{
			name: "dependency-counters-on-non-dependency-event",
			document: `{
				"event": "scan_progress",
				"schema_version": "1",
				"phase": "scan",
				"status": "completed",
				"duration_ms": 1,
				"details": {
					"deps_scanned": 0,
					"deps_skipped": 0,
					"deps_failed": 0,
					"deps_with_findings": 0,
					"total_dep_findings": 0
				}
			}`,
			wantValid: false,
		},
		{
			name: "completed-dependencies-with-incomplete",
			document: `{
				"event": "scan_progress",
				"schema_version": "1",
				"phase": "dependencies",
				"status": "completed",
				"parent_phase": "scan",
				"duration_ms": 1,
				"details": {
					"deps_scanned": 2,
					"deps_skipped": 0,
					"deps_failed": 0,
					"deps_incomplete": 1,
					"deps_with_findings": 1,
					"total_dep_findings": 3
				}
			}`,
			wantValid: true,
		},
		{
			name: "incomplete-count-without-dependency-counters",
			document: `{
				"event": "scan_progress",
				"schema_version": "1",
				"phase": "dependencies",
				"status": "completed",
				"parent_phase": "scan",
				"duration_ms": 1,
				"details": {"deps_incomplete": 1}
			}`,
			wantValid: false,
		},
		{
			name: "completed-detection-with-incomplete-files",
			document: `{
				"event": "scan_progress",
				"schema_version": "1",
				"phase": "detection",
				"status": "completed",
				"parent_phase": "scan",
				"duration_ms": 1,
				"details": {"files_incomplete": 2}
			}`,
			wantValid: true,
		},
		{
			name: "incomplete-files-on-failed-detection",
			document: `{
				"event": "scan_progress",
				"schema_version": "1",
				"phase": "detection",
				"status": "failed",
				"parent_phase": "scan",
				"duration_ms": 1,
				"details": {"files_incomplete": 2}
			}`,
			wantValid: false,
		},
		{
			name: "incomplete-files-on-dependency-event",
			document: `{
				"event": "scan_progress",
				"schema_version": "1",
				"phase": "dependencies",
				"status": "completed",
				"parent_phase": "scan",
				"duration_ms": 1,
				"details": {
					"deps_scanned": 2,
					"deps_skipped": 0,
					"deps_failed": 0,
					"deps_with_findings": 1,
					"total_dep_findings": 3,
					"files_incomplete": 2
				}
			}`,
			wantValid: false,
		},
		{
			name: "completed-dependencies-with-outcome-lists",
			document: `{
				"event": "scan_progress",
				"schema_version": "1",
				"phase": "dependencies",
				"status": "completed",
				"parent_phase": "scan",
				"duration_ms": 1,
				"details": {
					"deps_scanned": 2,
					"deps_skipped": 1,
					"deps_failed": 1,
					"deps_incomplete": 1,
					"deps_with_findings": 1,
					"total_dep_findings": 3,
					"deps_skipped_list": [{"module": "github.com/a/b", "version": "v1.0.0", "purl": "pkg:golang/github.com/a/b@v1.0.0", "reason": "no_local_source"}],
					"deps_failed_list": [{"module": "x", "version": "", "reason": "scan_failed", "error_code": "scanner_failed"}],
					"deps_incomplete_list": [{"module": "dep", "version": "1.0.0", "purl": "pkg:npm/dep@1.0.0", "reason": "time_or_memory_limit"}]
				}
			}`,
			wantValid: true,
		},
		{
			name: "completed-dependencies-with-unpinned-dependency",
			document: `{
				"event": "scan_progress",
				"schema_version": "1",
				"phase": "dependencies",
				"status": "completed",
				"parent_phase": "scan",
				"duration_ms": 1,
				"details": {
					"deps_scanned": 0,
					"deps_skipped": 1,
					"deps_failed": 0,
					"deps_incomplete": 0,
					"deps_with_findings": 0,
					"total_dep_findings": 0,
					"deps_skipped_list": [{"module": "requests", "version": "", "reason": "unpinned", "specifier": ">=2.31", "markers": ["python_version >= '3.8'"]}]
				}
			}`,
			wantValid: true,
		},
		{
			name: "outcome-list-without-dependency-counters",
			document: `{
				"event": "scan_progress",
				"schema_version": "1",
				"phase": "dependencies",
				"status": "completed",
				"parent_phase": "scan",
				"duration_ms": 1,
				"details": {"deps_skipped_list": []}
			}`,
			wantValid: false,
		},
		{
			name: "outcome-list-on-detection-event",
			document: `{
				"event": "scan_progress",
				"schema_version": "1",
				"phase": "detection",
				"status": "completed",
				"parent_phase": "scan",
				"duration_ms": 1,
				"details": {"files_incomplete": 1, "deps_incomplete_list": []}
			}`,
			wantValid: false,
		},
		{
			name: "outcome-entry-without-module",
			document: `{
				"event": "scan_progress",
				"schema_version": "1",
				"phase": "dependencies",
				"status": "completed",
				"parent_phase": "scan",
				"duration_ms": 1,
				"details": {
					"deps_scanned": 0,
					"deps_skipped": 1,
					"deps_failed": 0,
					"deps_with_findings": 0,
					"total_dep_findings": 0,
					"deps_skipped_list": [{"version": "1", "reason": "no_local_source"}]
				}
			}`,
			wantValid: false,
		},
		{
			name: "skipped-dependencies-with-ecosystem",
			document: `{
				"event": "scan_progress",
				"schema_version": "1",
				"phase": "dependencies",
				"status": "skipped",
				"parent_phase": "scan",
				"details": {"reason": "ecosystem_not_supported", "ecosystem": "python"}
			}`,
			wantValid: true,
		},
		{
			name: "ecosystem-on-completed-dependencies",
			document: `{
				"event": "scan_progress",
				"schema_version": "1",
				"phase": "dependencies",
				"status": "completed",
				"parent_phase": "scan",
				"duration_ms": 1,
				"details": {
					"deps_scanned": 0,
					"deps_skipped": 0,
					"deps_failed": 0,
					"deps_with_findings": 0,
					"total_dep_findings": 0,
					"ecosystem": "node"
				}
			}`,
			wantValid: false,
		},
		{
			name: "completed-dependencies-with-ecosystems",
			document: `{
				"event": "scan_progress",
				"schema_version": "1",
				"phase": "dependencies",
				"status": "completed",
				"parent_phase": "scan",
				"duration_ms": 1,
				"details": {
					"deps_scanned": 3,
					"deps_skipped": 0,
					"deps_failed": 0,
					"deps_with_findings": 1,
					"total_dep_findings": 2,
					"ecosystems": ["python", "node"],
					"ecosystems_skipped": [{"ecosystem": "rust", "reason": "lockfile_absent"}]
				}
			}`,
			wantValid: true,
		},
		{
			name: "completed-dependencies-with-no-skipped-ecosystem",
			document: `{
				"event": "scan_progress",
				"schema_version": "1",
				"phase": "dependencies",
				"status": "completed",
				"parent_phase": "scan",
				"duration_ms": 1,
				"details": {
					"deps_scanned": 3,
					"deps_skipped": 0,
					"deps_failed": 0,
					"deps_with_findings": 1,
					"total_dep_findings": 2,
					"ecosystems": ["python", "node"],
					"ecosystems_skipped": []
				}
			}`,
			wantValid: true,
		},
		{
			name: "completed-dependencies-with-a-failed-ecosystem",
			document: `{
				"event": "scan_progress",
				"schema_version": "1",
				"phase": "dependencies",
				"status": "completed",
				"parent_phase": "scan",
				"duration_ms": 1,
				"details": {
					"deps_scanned": 3,
					"deps_skipped": 0,
					"deps_failed": 0,
					"deps_with_findings": 1,
					"total_dep_findings": 2,
					"ecosystems": ["node"],
					"ecosystems_skipped": [{"ecosystem": "python", "reason": "resolution_failed", "error_code": "dependency_resolution_failed"}]
				}
			}`,
			wantValid: true,
		},
		{
			name: "skipped-ecosystem-entry-without-reason",
			document: `{
				"event": "scan_progress",
				"schema_version": "1",
				"phase": "dependencies",
				"status": "completed",
				"parent_phase": "scan",
				"duration_ms": 1,
				"details": {
					"deps_scanned": 3,
					"deps_skipped": 0,
					"deps_failed": 0,
					"deps_with_findings": 1,
					"total_dep_findings": 2,
					"ecosystems": ["python", "node"],
					"ecosystems_skipped": [{"ecosystem": "node"}]
				}
			}`,
			wantValid: false,
		},
		{
			name: "ecosystems-on-skipped-dependencies",
			document: `{
				"event": "scan_progress",
				"schema_version": "1",
				"phase": "dependencies",
				"status": "skipped",
				"parent_phase": "scan",
				"details": {"reason": "manifest_absent", "ecosystems": ["node"]}
			}`,
			wantValid: false,
		},
		{
			name: "empty-ecosystem-on-skip",
			document: `{
				"event": "scan_progress",
				"schema_version": "1",
				"phase": "dependencies",
				"status": "skipped",
				"parent_phase": "scan",
				"details": {"reason": "manifest_absent", "ecosystem": ""}
			}`,
			wantValid: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			result, err := gojsonschema.Validate(
				gojsonschema.NewReferenceLoader("file://"+schemaPath),
				gojsonschema.NewBytesLoader([]byte(tc.document)),
			)
			if err != nil {
				t.Fatalf("validate JSON against schema: %v", err)
			}
			if got := result.Valid(); got != tc.wantValid {
				t.Fatalf("schema validity = %v, want %v: %v", got, tc.wantValid, result.Errors())
			}
		})
	}
}
