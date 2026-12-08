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
	"errors"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeGH answers gh calls from recorded responses keyed by their arguments.
// A call with no recorded response fails, like an unreachable API.
type fakeGH struct {
	responses map[string]string
	calls     []string
}

func (f *fakeGH) run(_ context.Context, dir string, args ...string) ([]byte, error) {
	key := strings.Join(args, " ")
	if dir != "" {
		key = dir + ": " + key
	}
	f.calls = append(f.calls, key)
	body, ok := f.responses[key]
	if !ok {
		return nil, errors.New("no recorded response for " + key)
	}
	return []byte(body), nil
}

func fixture(t *testing.T, rel string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", rel))
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

const (
	repo = "o/r"
	head = "abc1230000000000000000000000000000000000"
	// Keys of the calls checkPR makes for repo#12 at head.
	keyView     = "pr view 12 -R o/r --json number,state,isDraft,mergeable,headRefOid,author,labels"
	keyRuns     = "api --paginate repos/o/r/actions/runs?head_sha=abc1230000000000000000000000000000000000&per_page=100"
	keyChecks   = "api --paginate repos/o/r/commits/abc1230000000000000000000000000000000000/check-runs?filter=latest&per_page=100"
	keyStatus   = "api --paginate repos/o/r/commits/abc1230000000000000000000000000000000000/status?per_page=100"
	keyReviews  = "api --paginate repos/o/r/pulls/12/reviews?per_page=100"
	keyComments = "api --paginate repos/o/r/pulls/12/comments?per_page=100"
	keyNotes    = "api --paginate repos/o/r/issues/12/comments?per_page=100"
	keyFiles    = "api --paginate repos/o/r/pulls/12/files?per_page=100"
	keyEvents   = "api --paginate repos/o/r/issues/12/events?per_page=100"

	// claudeSummary is the comment pr-review.yml leaves on a reviewed pull request.
	claudeSummary = `{"id":1,"user":{"login":"claude[bot]","type":"Bot"},"body":"No findings."}`
)

// assessment is ann's merge-risk comment for sha at level, last edited at.
func assessment(sha, level, at string) string {
	return `{"id":2,"user":{"login":"ann"},"body":"<!-- merge-risk sha=` + sha + ` level=` + level +
		` -->\n**Merge risk**","created_at":"2026-11-01T09:00:00Z","updated_at":"` + at + `"}`
}

// readyPR is a pull request that passes every readiness check.
func readyPR() map[string]string {
	return map[string]string{
		keyView:     `{"number":12,"state":"OPEN","isDraft":false,"mergeable":"MERGEABLE","headRefOid":"abc1230000000000000000000000000000000000","author":{"login":"ann"}}`,
		keyRuns:     `{"total_count":1,"workflow_runs":[{"name":"Lint","status":"completed","conclusion":"success"}]}`,
		keyChecks:   `{"total_count":1,"check_runs":[{"name":"build","status":"completed","conclusion":"success"}]}`,
		keyStatus:   `{"state":"pending","total_count":0,"statuses":[]}`,
		keyReviews:  `[]`,
		keyComments: `[]`,
		keyNotes:    "[" + claudeSummary + "," + assessment(head, "low", "2026-11-01T10:00:00Z") + "]",
		keyFiles:    `[{"filename":"internal/scan/export.go","status":"modified"}]`,
		keyEvents:   `[]`,
	}
}

func TestCheckPR(t *testing.T) {
	tests := []struct {
		name string
		key  string
		body string // "" removes the response: the call fails
		want string // "" means ready
	}{
		{"ready", "", "", ""},

		{"closed", keyView, `{"number":12,"state":"CLOSED","mergeable":"MERGEABLE","headRefOid":"abc1230000000000000000000000000000000000","author":{"login":"ann"}}`, "not open (state CLOSED)"},
		{"draft", keyView, `{"number":12,"state":"OPEN","isDraft":true,"mergeable":"MERGEABLE","headRefOid":"abc1230000000000000000000000000000000000","author":{"login":"ann"}}`, "is a draft"},
		{"pr unreadable", keyView, "", "cannot read the pull request"},
		{"pr unparseable", keyView, `not json`, "cannot read the pull request: unparseable"},
		{"pr wrong number", keyView, `{"number":13,"state":"OPEN","mergeable":"MERGEABLE","headRefOid":"abc1230000000000000000000000000000000000","author":{"login":"ann"}}`, "unexpected response"},

		{"conflict", keyView, `{"number":12,"state":"OPEN","mergeable":"CONFLICTING","headRefOid":"abc1230000000000000000000000000000000000","author":{"login":"ann"}}`, "merge conflict"},
		{"mergeability unknown", keyView, `{"number":12,"state":"OPEN","mergeable":"UNKNOWN","headRefOid":"abc1230000000000000000000000000000000000","author":{"login":"ann"}}`, "still computing mergeability, retry"},

		{"workflow running", keyRuns, `{"workflow_runs":[{"name":"Lint","status":"in_progress"}]}`, `workflow "Lint" has not finished`},
		{"workflow queued on a later page", keyRuns, `{"workflow_runs":[{"name":"A","status":"completed"}]}{"workflow_runs":[{"name":"B","status":"queued"}]}`, `workflow "B" has not finished`},
		{"workflow runs unreadable", keyRuns, "", "cannot read the workflow runs"},
		{"workflow runs missing key", keyRuns, `{"message":"Not Found"}`, "no workflow_runs"},
		{"no workflow runs", keyRuns, `{"workflow_runs":[]}`, ""},

		{"no check runs", keyChecks, `{"check_runs":[]}`, "no check runs"},
		{"check running", keyChecks, `{"check_runs":[{"name":"test","status":"in_progress"}]}`, `check "test" has not finished`},
		{"check failed", keyChecks, `{"check_runs":[{"name":"test","status":"completed","conclusion":"failure"}]}`, `check "test" finished with failure`},
		{"check timed out", keyChecks, `{"check_runs":[{"name":"test","status":"completed","conclusion":"timed_out"}]}`, "finished with timed_out"},
		{"check needs action", keyChecks, `{"check_runs":[{"name":"test","status":"completed","conclusion":"action_required"}]}`, "finished with action_required"},
		{"check neutral and skipped", keyChecks, `{"check_runs":[{"name":"a","status":"completed","conclusion":"neutral"},{"name":"b","status":"completed","conclusion":"skipped"}]}`, ""},
		{"check failed on a later page", keyChecks, `{"check_runs":[{"name":"a","status":"completed","conclusion":"success"}]}{"check_runs":[{"name":"b","status":"completed","conclusion":"failure"}]}`, `check "b" finished with failure`},
		{"check runs unreadable", keyChecks, "", "cannot read the check runs"},
		{"check runs unparseable", keyChecks, `{"check_runs":[`, "cannot read the check runs: unparseable"},
		{"check runs empty output", keyChecks, ` `, "empty response"},

		{"status pending", keyStatus, `{"statuses":[{"context":"ci/x","state":"pending"}]}`, `status "ci/x" has not finished`},
		{"status failed", keyStatus, `{"statuses":[{"context":"ci/x","state":"failure"}]}`, `status "ci/x" finished with failure`},
		{"status success", keyStatus, `{"statuses":[{"context":"ci/x","state":"success"}]}`, ""},
		{"statuses unreadable", keyStatus, "", "cannot read the commit statuses"},

		{"changes requested", keyReviews, `[{"user":{"login":"amy"},"state":"CHANGES_REQUESTED"}]`, "amy requested changes"},
		{"changes requested then a comment", keyReviews, `[{"user":{"login":"amy"},"state":"CHANGES_REQUESTED"},{"user":{"login":"amy"},"state":"COMMENTED"}]`, "amy requested changes"},
		{"changes requested then approved", keyReviews, `[{"user":{"login":"amy"},"state":"CHANGES_REQUESTED"},{"user":{"login":"amy"},"state":"APPROVED"}]`, ""},
		{"changes requested then dismissed", keyReviews, `[{"user":{"login":"amy"},"state":"DISMISSED"}]`, ""},
		{"another reviewer approved", keyReviews, `[{"user":{"login":"amy"},"state":"CHANGES_REQUESTED"},{"user":{"login":"bob"},"state":"APPROVED"}]`, "amy requested changes"},
		{"reviews unreadable", keyReviews, "", "cannot read the reviews"},

		{"bot comment without reply", keyComments, `[{"id":1,"user":{"login":"claude[bot]"},"path":"a.go","line":3}]`, "by claude[bot] on a.go:3 has no reply"},
		{"bot comment with reply", keyComments, `[{"id":1,"user":{"login":"claude[bot]"}},{"id":2,"in_reply_to_id":1,"user":{"login":"amy"}}]`, ""},
		{"bot comment answered by the bot", keyComments, `[{"id":1,"user":{"login":"claude[bot]"}},{"id":2,"in_reply_to_id":1,"user":{"login":"claude[bot]"},"path":"a.go","line":4}]`, "a.go:4 has no reply"},
		{"bot reply in a human thread", keyComments, `[{"id":1,"user":{"login":"amy"}},{"id":2,"in_reply_to_id":1,"user":{"login":"claude[bot]"},"path":"b.go","line":5}]`, "b.go:5 has no reply"},
		{"reply to another thread", keyComments, `[{"id":1,"user":{"login":"claude[bot]"},"path":"a.go","line":3},{"id":5,"user":{"login":"amy"}},{"id":6,"in_reply_to_id":5,"user":{"login":"amy"}}]`, "a.go:3 has no reply"},
		{"human comment without reply", keyComments, `[{"id":1,"user":{"login":"amy"}}]`, ""},
		{"comments unreadable", keyComments, "", "cannot read the review comments"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			responses := readyPR()
			if tc.key != "" {
				if tc.body == "" {
					delete(responses, tc.key)
				} else {
					responses[tc.key] = tc.body
				}
			}
			reasons := checkPR(context.Background(), client{gh: &fakeGH{responses: responses}, repo: repo}, 12)
			if tc.want == "" {
				if len(reasons) != 0 {
					t.Fatalf("want ready, got %q", reasons)
				}
				return
			}
			if len(reasons) != 1 || !strings.Contains(reasons[0], tc.want) {
				t.Fatalf("want one reason containing %q, got %q", tc.want, reasons)
			}
		})
	}
}

// TestCheckPRSupersededRuns judges a head on which a workflow ran twice, as
// PR hygiene does when a pull request body is edited: workflow 7 ran as suite
// 100 (run 1) and again as suite 200 (run 2); workflow 8 ran once as suite 300.
func TestCheckPRSupersededRuns(t *testing.T) {
	const runs = `{"workflow_runs":[` +
		`{"name":"PR hygiene","status":"completed","workflow_id":7,"run_number":1,"check_suite_id":100},` +
		`{"name":"PR hygiene","status":"completed","workflow_id":7,"run_number":2,"check_suite_id":200},` +
		`{"name":"Test","status":"completed","workflow_id":8,"run_number":5,"check_suite_id":300}]}`
	check := func(name, conclusion string, suite string) string {
		return `{"name":"` + name + `","status":"completed","conclusion":"` + conclusion + `","check_suite":{"id":` + suite + `}}`
	}
	tests := []struct {
		name   string
		runs   string
		checks []string
		want   string // "" means ready
	}{
		{
			"failed check of the superseded run is ignored", runs,
			[]string{check("feature-map", "failure", "100"), check("feature-map", "success", "200"), check("test", "success", "300")},
			"",
		},
		{
			"failed check of the newest run blocks", runs,
			[]string{check("feature-map", "success", "100"), check("feature-map", "failure", "200"), check("test", "success", "300")},
			`check "feature-map" finished with failure`,
		},
		{
			"same job name in another workflow counts", runs,
			[]string{check("lint", "failure", "300"), check("lint", "success", "200")},
			`check "lint" finished with failure`,
		},
		{
			"check of another app counts", runs,
			[]string{check("CodeQL", "failure", "999"), check("feature-map", "success", "200")},
			`check "CodeQL" finished with failure`,
		},
		{
			"superseded run still running does not block", strings.Replace(runs, `"status":"completed","workflow_id":7,"run_number":1`, `"status":"in_progress","workflow_id":7,"run_number":1`, 1),
			[]string{check("feature-map", "success", "200")},
			"",
		},
		{
			"newest run still running blocks", strings.Replace(runs, `"status":"completed","workflow_id":7,"run_number":2`, `"status":"in_progress","workflow_id":7,"run_number":2`, 1),
			[]string{check("feature-map", "failure", "100"), check("test", "success", "300")},
			`workflow "PR hygiene" has not finished`,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			responses := readyPR()
			responses[keyRuns] = tc.runs
			responses[keyChecks] = `{"check_runs":[` + strings.Join(tc.checks, ",") + `]}`
			reasons := checkPR(context.Background(), client{gh: &fakeGH{responses: responses}, repo: repo}, 12)
			if tc.want == "" {
				if len(reasons) != 0 {
					t.Fatalf("want ready, got %q", reasons)
				}
				return
			}
			if len(reasons) != 1 || !strings.Contains(reasons[0], tc.want) {
				t.Fatalf("want one reason containing %q, got %q", tc.want, reasons)
			}
		})
	}
}

// recordedPR803 is scanoss/crypto-finder#803 as recorded just after it merged.
func recordedPR803(t *testing.T) map[string]string {
	const sha = "18a6545eb3bce9f5ee30826fb886457d27e14e92"
	const base = "api --paginate repos/scanoss/crypto-finder/"
	return map[string]string{
		"pr view 803 -R scanoss/crypto-finder --json number,state,isDraft,mergeable,headRefOid,author,labels": fixture(t, "pr803/pr.json"),
		base + "actions/runs?head_sha=" + sha + "&per_page=100":                                               fixture(t, "pr803/runs.json"),
		base + "commits/" + sha + "/check-runs?filter=latest&per_page=100":                                    fixture(t, "pr803/check-runs.json"),
		base + "commits/" + sha + "/status?per_page=100":                                                      fixture(t, "pr803/status.json"),
		base + "pulls/803/reviews?per_page=100":                                                               fixture(t, "pr803/reviews.json"),
		base + "pulls/803/comments?per_page=100":                                                              fixture(t, "pr803/comments.json"),
		base + "issues/803/comments?per_page=100":                                                             fixture(t, "pr803/issue-comments.json"),
		base + "pulls/803/files?per_page=100":                                                                 fixture(t, "pr803/files.json"),
		base + "issues/803/events?per_page=100":                                                               fixture(t, "pr803/events.json"),
	}
}

// TestCheckPRRecorded judges scanoss/crypto-finder#803, which merged before
// the gate asked for Claude's review and a merge-risk assessment, and which
// changed .github/workflows/test.yml.
func TestCheckPRRecorded(t *testing.T) {
	const view = "pr view 803 -R scanoss/crypto-finder --json number,state,isDraft,mergeable,headRefOid,author,labels"
	const notes = "api --paginate repos/scanoss/crypto-finder/issues/803/comments?per_page=100"
	const sha = "18a6545eb3bce9f5ee30826fb886457d27e14e92"
	responses := recordedPR803(t)
	c := client{gh: &fakeGH{responses: responses}, repo: "scanoss/crypto-finder"}
	reasons := checkPR(context.Background(), c, 803)
	want := []string{
		"the pull request is not open (state MERGED)",
		"Claude has not reviewed this pull request",
		"no merge-risk assessment of the head commit 18a6545eb",
	}
	if len(reasons) != len(want) {
		t.Fatalf("merged #803: got %q, want %q", reasons, want)
	}
	for i := range want {
		if !strings.HasPrefix(reasons[i], want[i]) {
			t.Fatalf("merged #803: reason %d is %q, want it to start with %q", i, reasons[i], want[i])
		}
	}

	// Open, reviewed by Claude and judged low, the workflow change still makes it high.
	responses[view] = strings.Replace(fixture(t, "pr803/pr.json"), `"state":"MERGED"`, `"state":"OPEN"`, 1)
	responses[view] = strings.Replace(responses[view], `"mergeable":"UNKNOWN"`, `"mergeable":"MERGEABLE"`, 1)
	responses[notes] = `[` + claudeSummary + `,{"id":9,"user":{"login":"matiasdaloia"},"body":"<!-- merge-risk sha=` + sha +
		` level=low -->","created_at":"2026-11-02T10:20:00Z","updated_at":"2026-11-02T10:20:00Z"}]`
	reasons = checkPR(context.Background(), c, 803)
	wantHigh := "merge risk is high (CI, release and tagging workflows (`.github/workflows/test.yml`) sets at least high)"
	if len(reasons) != 1 || !strings.HasPrefix(reasons[0], wantHigh) {
		t.Fatalf("open #803: want one reason starting %q, got %q", wantHigh, reasons)
	}
}

func TestRunCheckExitCodes(t *testing.T) {
	var out bytes.Buffer
	if code := run(context.Background(), []string{"check", "--pr", "12", "--repo", repo}, nil, &out, &out, &fakeGH{responses: readyPR()}); code != 0 {
		t.Fatalf("ready: exit %d, output %s", code, out.String())
	}
	out.Reset()
	responses := readyPR()
	responses[keyView] = `{"number":12,"state":"OPEN","isDraft":true,"mergeable":"CONFLICTING","headRefOid":"abc1230000000000000000000000000000000000","author":{"login":"ann"}}`
	code := run(context.Background(), []string{"check", "--pr", "12", "--repo", repo}, nil, &out, &out, &fakeGH{responses: responses})
	if code != 1 || !strings.Contains(out.String(), "- the pull request is a draft\n- the pull request has a merge conflict") {
		t.Fatalf("not ready: exit %d, want 1 and every reason on its own line, output:\n%s", code, out.String())
	}
}

const (
	mergeSHA      = "m1"
	keyPulls      = "api --paginate repos/o/r/commits/m1/pulls?per_page=100"
	keyIssueNotes = "api --paginate repos/o/r/issues/12/comments?per_page=100"
	pulls12       = `[{"number":12,"merged_at":"2026-10-30T19:32:04Z","merge_commit_sha":"m1","head":{"sha":"abc1230000000000000000000000000000000000"}}]`
)

func TestAudit(t *testing.T) {
	tests := []struct {
		name      string
		responses map[string]string
		comment   bool
		want      string
		posted    bool
	}{
		{
			name: "green before merge",
			responses: map[string]string{
				keyPulls:  pulls12,
				keyChecks: `{"check_runs":[{"name":"test","status":"completed","conclusion":"success","completed_at":"2026-10-30T19:31:35Z"}]}`,
				keyStatus: `{"statuses":[{"context":"ci/x","state":"success","updated_at":"2026-10-30T19:00:00Z"}]}`,
			},
			comment: true,
			want:    "#12 merged with every check green",
		},
		{
			name: "check finished after the merge",
			responses: map[string]string{
				keyPulls:      pulls12,
				keyChecks:     `{"check_runs":[{"name":"test","status":"completed","conclusion":"success","completed_at":"2026-10-30T19:40:00Z"}]}`,
				keyStatus:     `{"statuses":[]}`,
				keyIssueNotes: `[{"body":"lgtm"}]`,
			},
			comment: true,
			want:    `check "test" finished at 2026-10-30T19:40:00Z, after the merge at 2026-10-30T19:32:04Z`,
			posted:  true,
		},
		{
			name: "status finished after the merge, no comment asked",
			responses: map[string]string{
				keyPulls:  pulls12,
				keyChecks: `{"check_runs":[{"name":"test","status":"completed","conclusion":"success","completed_at":"2026-10-30T19:00:00Z"}]}`,
				keyStatus: `{"statuses":[{"context":"ci/x","state":"success","updated_at":"2026-10-30T19:33:00Z"}]}`,
			},
			want: `status "ci/x" finished at 2026-10-30T19:33:00Z, after the merge`,
		},
		{
			name: "red check, already commented",
			responses: map[string]string{
				keyPulls:      pulls12,
				keyChecks:     `{"check_runs":[{"name":"test","status":"completed","conclusion":"failure","completed_at":"2026-10-30T19:00:00Z"}]}`,
				keyStatus:     `{"statuses":[]}`,
				keyIssueNotes: `[{"body":"x"}][{"body":"<!-- merge-audit -->\nold"}]`,
			},
			comment: true,
			want:    "already commented on #12",
		},
		{
			name:      "no pull request merged as the commit",
			responses: map[string]string{keyPulls: `[{"number":9,"merged_at":"2026-10-30T19:32:04Z","merge_commit_sha":"other"}]`},
			comment:   true,
			want:      "no pull request was merged as this commit",
		},
		{
			name:      "pull requests unreadable",
			responses: map[string]string{},
			comment:   true,
			want:      "cannot find the pull request",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeGH{responses: tc.responses}
			var out bytes.Buffer
			code := run(context.Background(), append([]string{"audit", "--sha", mergeSHA, "--repo", repo}, commentFlag(tc.comment)...), nil, &out, &out, f)
			if code != 0 {
				t.Fatalf("audit exits 0 whatever it finds, got %d", code)
			}
			if !strings.Contains(out.String(), tc.want) {
				t.Fatalf("want output containing %q, got:\n%s", tc.want, out.String())
			}
			posted := false
			for _, call := range f.calls {
				if strings.HasPrefix(call, "api --method POST repos/o/r/issues/12/comments -f body=<!-- merge-audit -->") {
					posted = true
				}
			}
			if posted != tc.posted {
				t.Fatalf("posted a comment: %v, want %v; calls %q", posted, tc.posted, f.calls)
			}
		})
	}
}

func commentFlag(on bool) []string {
	if on {
		return []string{"--comment"}
	}
	return nil
}

// TestAuditRecorded judges the merge of scanoss/crypto-finder#800, whose
// last check finished 29 s before it merged.
func TestAuditRecorded(t *testing.T) {
	const sha = "5ee6d7b9f9d71afe6dfdc6cc1b0e5c204dbcd179"
	const pullHead = "0d9e78a28461e10140ab837744abe0fbdd3d380f"
	const base = "api --paginate repos/scanoss/crypto-finder/"
	responses := map[string]string{
		base + "commits/" + sha + "/pulls?per_page=100":                         fixture(t, "merge800/pulls.json"),
		base + "commits/" + pullHead + "/check-runs?filter=latest&per_page=100": fixture(t, "merge800/check-runs.json"),
		base + "commits/" + pullHead + "/status?per_page=100":                   fixture(t, "merge800/status.json"),
	}
	var out bytes.Buffer
	run(context.Background(), []string{"audit", "--sha", sha, "--repo", "scanoss/crypto-finder"}, nil, &out, &out, &fakeGH{responses: responses})
	if want := "#800 merged with every check green"; !strings.Contains(out.String(), want) {
		t.Fatalf("want %q, got:\n%s", want, out.String())
	}

	// Had it merged before the test check finished, the audit says so.
	early := maps.Clone(responses)
	early[base+"commits/"+sha+"/pulls?per_page=100"] = strings.Replace(
		fixture(t, "merge800/pulls.json"), `"merged_at":"2026-10-30T19:32:04Z"`, `"merged_at":"2026-10-30T19:20:00Z"`, 1)
	if early[base+"commits/"+sha+"/pulls?per_page=100"] == responses[base+"commits/"+sha+"/pulls?per_page=100"] {
		t.Fatal("fixture no longer holds the merged_at this test rewrites")
	}
	out.Reset()
	run(context.Background(), []string{"audit", "--sha", sha, "--repo", "scanoss/crypto-finder"}, nil, &out, &out, &fakeGH{responses: early})
	if want := `check "test" finished at 2026-10-30T19:31:35Z, after the merge at 2026-10-30T19:20:00Z`; !strings.Contains(out.String(), want) {
		t.Fatalf("want %q, got:\n%s", want, out.String())
	}
}
