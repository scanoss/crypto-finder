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

package main

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"testing"
)

const keyUATPull = "api --paginate repos/o/r/pulls/12"

func uatPR(repoID, milestoneID int64, paths ...string) map[string]string {
	responses := readyPR()
	responses[keyNotes] = "[" + claudeSummary + "," + assessment(head, "medium", "2026-11-01T10:00:00Z") + "]"
	responses[keyUATPull] = fmt.Sprintf(`{
		"number":12,"changed_files":%d,
		"base":{"ref":"main","repo":{"id":%d,"owner":{"id":50915407}}},
		"head":{"sha":"%s","repo":{"id":%d}},
		"milestone":{"id":%d,"title":"Binaries UAT","state":"open"}
	}`, len(paths), repoID, head, repoID, milestoneID)
	responses[keyFiles] = `[{"filename":"` + strings.Join(paths, `"},{"filename":"`) + `"}]`
	return responses
}

func TestBinaryUATScope(t *testing.T) {
	tests := []struct {
		name      string
		responses map[string]string
		want      string
	}{
		{"service", uatPR(1240183729, 20466727,
			"CHANGELOG.md", "docs/openapi.yaml", "docs/services/binaries.md",
			"pkg/binaries/families_test.go", "pkg/binaries/rules.go",
			"pkg/binaries/service.go", "pkg/binaries/service_test.go", "pkg/binaries/types.go",
			"sdk/go/types.gen.go", "sdk/java/src/main/java/com/scanoss/api/types/model/BinaryComponent.java"), ""},
		{"resolver", uatPR(1240183729, 20466727,
			"CHANGELOG.md", "docs/services/cryptography.md",
			"pkg/reachability/fixture_test.go", "pkg/reachability/reader.go", "pkg/reachability/resolve.go",
			"pkg/reachability/resolve_test.go", "pkg/reachability/service.go", "pkg/reachability/service_test.go",
			"pkg/reachability/store_duckdb_test.go"), ""},
		{"CLI", uatPR(1299391096, 20466729,
			"CHANGELOG.md", "CLIENT_HELP.md", "go.mod", "go.sum", "pkg/binaryscan/binaryscan_test.go"), ""},
		{"CLI command", uatPR(1299391096, 20466729, "cmd/binary.go", "cmd/binary_test.go", "README.md"), ""},
		{"unrelated repo", uatPR(1, 20466727, "pkg/binaries/service.go"), "merge risk is medium"},
		{"other milestone", uatPR(1240183729, 20466729, "pkg/binaries/service.go"), "merge risk is medium"},
		{"wrong repo paths", uatPR(1299391096, 20466729, "pkg/binaries/service.go"), "merge risk is medium"},
		{"mixed", uatPR(1240183729, 20466727, "pkg/binaries/service.go", "pkg/other.go"), "merge risk is medium"},
		{"no anchor", uatPR(1240183729, 20466727, "docs/services/binaries.md", "pkg/reachability/service.go"), "merge risk is medium"},
		{"dependencies only", uatPR(1299391096, 20466729, "go.mod", "go.sum"), "merge risk is medium"},
		{"prefix", uatPR(1299391096, 20466729, "pkg/binaryscan2/other.go"), "merge risk is medium"},
		{"traversal", uatPR(1299391096, 20466729, "pkg/binaryscan/../other.go"), "merge risk is medium"},
		{"duplicate", uatPR(1299391096, 20466729, "cmd/binary.go", "cmd/binary.go"), "merge risk is medium"},
		{"high floor", uatPR(1299391096, 20466729, "cmd/binary.go", "scripts/mergeready/decide.go"), "merge risk is high"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			checkUATHook(t, tc.responses, tc.want)
		})
	}
}

func TestBinaryUATControls(t *testing.T) {
	cli := func() map[string]string { return uatPR(1299391096, 20466729, "go.mod", "cmd/binary.go") }
	metadata := cli()[keyUATPull]
	for _, tc := range []struct{ name, old, replacement string }{
		{"closed", "open", "closed"},
		{"renamed", "Binaries UAT", "Binaries UAT 2"},
		{"recreated", "20466729", "1234"},
		{"missing milestone", "milestone", "missing"},
		{"different PR", `"number":12`, `"number":13`},
		{"head changed", head, "other"},
		{"transfer", "50915407", "42"},
		{"fork", `"sha":"` + head + `","repo":{"id":1299391096`, `"sha":"` + head + `","repo":{"id":42`},
		{"other base", "main", "release"},
		{"incomplete", `"changed_files":2`, `"changed_files":3`},
		{"rename", `"changed_files":2`, `"changed_files":1`},
		{"malformed", metadata, "{"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := cli()
			r[keyUATPull] = strings.Replace(metadata, tc.old, tc.replacement, 1)
			checkUATHook(t, r, "merge risk is medium")
		})
	}

	r := cli()
	delete(r, keyUATPull)
	checkUATHook(t, r, "merge risk is medium")
	r[keyReviews] = `[{"user":{"login":"bob","type":"User"},"state":"APPROVED","commit_id":"` + head + `"}]`
	r["api --paginate repos/o/r/collaborators/bob/permission"] = `{"permission":"write"}`
	checkUATHook(t, r, "")

	for _, tc := range []struct{ name, key, value, want string }{
		{"floor medium", keyNotes, readyPR()[keyNotes], ""},
		{"high", keyNotes, strings.Replace(cli()[keyNotes], "level=medium", "level=high", 1), "merge risk is high"},
		{"stale", keyNotes, strings.Replace(cli()[keyNotes], head, strings.Repeat("0", 40), 1), "no merge-risk assessment"},
		{"untrusted", keyNotes, strings.Replace(cli()[keyNotes], "ann", "eve", 1), "no merge-risk assessment"},
		{"no Claude", keyNotes, "[" + assessment(head, "medium", "2026-11-01T10:00:00Z") + "]", "Claude has not reviewed"},
		{"unanswered", keyComments, `[{"id":1,"user":{"login":"claude[bot]"}}]`, "has no reply"},
		{"red CI", keyChecks, `{"check_runs":[{"name":"build","status":"completed","conclusion":"failure"}]}`, "finished with failure"},
		{"conflict", keyView, strings.Replace(cli()[keyView], "MERGEABLE", "CONFLICTING", 1), "merge conflict"},
		{"review", keyReviews, `[{"user":{"login":"bob"},"state":"CHANGES_REQUESTED"}]`, "requested changes"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := cli()
			r[tc.key] = tc.value
			checkUATHook(t, r, tc.want)
		})
	}
}

func TestBinaryUATRequiresClaude(t *testing.T) {
	r := uatPR(1299391096, 20466729, "cmd/binary.go")
	r[keyNotes] = "[" + assessment(head, "medium", "2026-11-01T10:00:00Z") + "]"
	// An older label can stand in for Claude, but cannot accept this assessment.
	r[keyView] = strings.Replace(r[keyView], `"state":"OPEN"`, `"state":"OPEN","labels":[{"name":"risk-accepted"}]`, 1)
	r[keyEvents] = `[{"event":"labeled","actor":{"login":"bob"},"label":{"name":"risk-accepted"},"created_at":"2026-11-01T09:00:00Z"}]`
	r["api --paginate repos/o/r/collaborators/bob/permission"] = `{"permission":"write"}`
	checkUATHook(t, r, "merge risk is medium")
	for _, state := range []string{"PENDING", "DISMISSED", ""} {
		r[keyReviews] = fmt.Sprintf(`[{"user":{"login":"claude[bot]","type":"Bot"},"state":%q}]`, state)
		checkUATHook(t, r, "merge risk is medium")
	}
	r[keyReviews] = `[{"user":{"login":"claude[bot]","type":"Bot"},"state":"COMMENTED"}]`
	checkUATHook(t, r, "")
}

func checkUATHook(t *testing.T, responses map[string]string, want string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	input := event(t, "Bash", "gh api -X PUT repos/o/r/pulls/12/merge")
	code := run(context.Background(), []string{"hook"}, strings.NewReader(input), &stdout, &stderr, &fakeGH{responses: responses})
	if want == "" {
		if code != 0 {
			t.Fatalf("want ready, exit %d: %s", code, stderr.String())
		}
		return
	}
	if code != 2 || !strings.Contains(stderr.String(), want) {
		t.Fatalf("want hook to block with %q, exit %d: %s", want, code, stderr.String())
	}
}
