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
	"context"
	"encoding/json"
	"io/fs"
	"slices"
	"strconv"
	"strings"
)

const (
	uatOwnerID    = 50915407
	serviceRepoID = 1240183729
	cliRepoID     = 1299391096
)

// Pin both IDs. A repository or milestone recreated under the same name
// must not inherit the exception.
type binaryScope struct {
	milestoneID int64
	directory   string
	files       []string
	companions  []string
}

var binaryScopes = map[int64]binaryScope{
	serviceRepoID: {
		milestoneID: 20466727,
		directory:   "pkg/binaries/",
		files:       []string{"pkg/reachability/resolve.go"},
		companions: []string{
			"CHANGELOG.md", "docs/openapi.yaml", "docs/services/binaries.md", "docs/services/cryptography.md",
			"pkg/reachability/fixture_test.go", "pkg/reachability/reader.go", "pkg/reachability/resolve_test.go",
			"pkg/reachability/service.go", "pkg/reachability/service_test.go", "pkg/reachability/store_duckdb_test.go",
			"sdk/go/types.gen.go", "sdk/java/src/main/java/com/scanoss/api/types/model/BinaryComponent.java",
		},
	},
	cliRepoID: {
		milestoneID: 20466729,
		directory:   "pkg/binaryscan/",
		files:       []string{"cmd/binary.go", "cmd/binary_test.go"},
		companions:  []string{"CHANGELOG.md", "CLIENT_HELP.md", "README.md", "go.mod", "go.sum"},
	},
}

func (s binaryScope) covers(paths []string) bool {
	binaryChange := false
	seen := make(map[string]bool, len(paths))
	for _, p := range paths {
		if seen[p] || !fs.ValidPath(p) || strings.ContainsAny(p, "\\\x00\r\n") {
			return false
		}
		seen[p] = true
		switch {
		case strings.HasPrefix(p, s.directory), slices.Contains(s.files, p):
			binaryChange = true
		case !slices.Contains(s.companions, p):
			return false
		}
	}
	return binaryChange
}

// The usual human substitute for Claude cannot grant this exception.
func reviewedForUAT(comments []issueComment, reviews []review) bool {
	if claudeCommented(comments) {
		return true
	}
	for _, r := range reviews {
		if r.User.Login == reviewBot && (r.State == "COMMENTED" || r.State == "APPROVED") {
			return true
		}
	}
	return false
}

// inBinaryUAT checks the live milestone, not a claim in the PR or assessment.
// Missing or inconsistent data leaves the normal human approval path in force.
func inBinaryUAT(ctx context.Context, c client, pr pullRequest, paths []string) bool {
	raw, err := c.get(ctx, "pulls/"+strconv.Itoa(pr.Number))
	if err != nil {
		return false
	}
	var p struct {
		Number       int
		ChangedFiles int `json:"changed_files"`
		Milestone    struct {
			ID           int64
			Title, State string
		}
		Base struct {
			Ref  string
			Repo struct {
				ID    int64
				Owner struct{ ID int64 }
			}
		}
		Head struct {
			SHA  string
			Repo struct{ ID int64 }
		}
	}
	if json.Unmarshal(raw, &p) != nil || p.Number != pr.Number || p.Head.SHA != pr.HeadRefOid {
		return false
	}
	// The files endpoint caps results at 3000. Renames also need a person:
	// changedPaths includes the old name, so the counts won't match.
	if p.ChangedFiles > 3000 || p.ChangedFiles != len(paths) {
		return false
	}
	scope, ok := binaryScopes[p.Base.Repo.ID]
	return ok && p.Base.Ref == "main" && p.Base.Repo.Owner.ID == uatOwnerID && p.Head.Repo.ID == p.Base.Repo.ID &&
		p.Milestone.ID == scope.milestoneID && p.Milestone.Title == "Binaries UAT" && p.Milestone.State == "open" &&
		scope.covers(paths)
}
