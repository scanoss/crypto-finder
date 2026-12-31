// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: GPL-2.0-only

package dependency

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"

	"github.com/scanoss/crypto-finder/internal/failure"
)

func TestKeepOneJavaVersion(t *testing.T) {
	codec := func(v string) Dependency { return Dependency{Module: "org.example:codec", Version: v} }
	build := func(selected map[string]string) *ResolveResult {
		return &ResolveResult{
			SelectedVersions: selected,
			Dependencies: []Dependency{
				codec("1.15"), codec("1.21.0"), codec("1.9"),
				{Module: "org.example:only-old", Version: "1.0"},
				{Module: "org.example:tree-only", Version: "1.0"},
			},
			VersionedGraph: map[string][]Ref{
				"app":                    {{Module: "org.example:codec", Version: "1.21.0"}},
				"tool":                   {{Module: "org.example:codec", Version: "1.15"}},
				"org.example:codec@1.15": {{Module: "org.example:only-old", Version: "1.0"}, {Module: "org.example:tree-only", Version: "1.0"}},
			},
			// Maven names an edge it prints elsewhere here only.
			OmittedEdges: map[string][]Ref{"app": {{Module: "org.example:tree-only", Version: "1.0"}}},
		}
	}
	for name, tc := range map[string]struct {
		selected map[string]string
		want     string
		others   []string
	}{
		"the version the application runs": {map[string]string{"org.example:codec": "1.15"}, "1.15", []string{"1.9", "1.21.0"}},
		"the highest, not the first text":  {nil, "1.21.0", []string{"1.9", "1.15"}},
		"a selection the closure lacks":    {map[string]string{"org.example:codec": "7"}, "1.21.0", []string{"1.9", "1.15"}},
	} {
		t.Run(name, func(t *testing.T) {
			result := build(tc.selected)
			KeepOneJavaVersion(result)
			var kept, others []string
			for _, dep := range result.Dependencies {
				if dep.Module == "org.example:codec" {
					kept = append(kept, dep.Version)
				}
			}
			for _, dep := range result.OtherVersions {
				others = append(others, dep.Version)
			}
			if !slices.Equal(kept, []string{tc.want}) || !slices.Equal(others, tc.others) {
				t.Fatalf("kept %v, others %v; want %s and %v", kept, others, tc.want, tc.others)
			}
			if want := (Ref{Module: "org.example:codec", Version: tc.want}); !containsDependencyRef(result.VersionedGraph["tool"], want) {
				t.Errorf("tool requires %v, want %v", result.VersionedGraph["tool"], want)
			}
			under := slices.ContainsFunc(result.UnderOtherVersions, func(d Dependency) bool { return d.Module == "org.example:only-old" })
			if under != (tc.want != "1.15") {
				t.Errorf("packages only another version requires = %v", result.UnderOtherVersions)
			}
			if !slices.ContainsFunc(result.Dependencies, func(d Dependency) bool { return d.Module == "org.example:tree-only" }) {
				t.Error("dropped a package an omitted edge still leads to")
			}
		})
	}
}

// TestGradleSelectsTheApplicationVersions resolves a real multi-project build
// with no selector. The library core is walked in its own classpath, where it
// gets shared 1.0, and in the server's, where the driver raises shared to
// 1.21.0: the export must hold both and name the server's. A library that
// disables bootJar, or any project sorting before the server, takes no
// precedence.
func TestGradleSelectsTheApplicationVersions(t *testing.T) {
	if _, err := exec.LookPath("gradle"); err != nil || testing.Short() {
		t.Skip("needs real Gradle")
	}
	repo := t.TempDir()
	for _, version := range []string{"1.0", "1.15", "1.21.0", "9.0"} {
		publishFixtureArtifact(t, repo, "shared", version, nil)
	}
	publishFixtureArtifact(t, repo, "driver", "1.0", []string{"shared:1.21.0"})
	project := t.TempDir()
	for name, content := range map[string]string{
		"settings.gradle":   "rootProject.name='fixture'\ninclude 'a-tool', 'core', 'server', 'bench'\n",
		"build.gradle":      fmt.Sprintf("subprojects { apply plugin: 'java-library'; repositories { maven { url = uri(%q) } } }", repo),
		"core/build.gradle": "dependencies { implementation 'org.example:shared:1.0' }",
		// Deployable, but packages less of the workspace.
		"a-tool/build.gradle": "apply plugin: 'application'\ndependencies { implementation 'org.example:shared:1.15' }",
		// Packages as much as the server, but is a library.
		"bench/build.gradle":  "dependencies { implementation project(':core'); implementation 'org.example:shared:9.0' }",
		"server/build.gradle": "apply plugin: 'application'\ndependencies { implementation project(':core'); runtimeOnly 'org.example:driver:1.0' }",
	} {
		path := filepath.Join(project, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	result, err := NewJavaResolver().Resolve(context.Background(), project)
	if err != nil {
		var fe *failure.Error
		if errors.As(err, &fe) {
			t.Log(fe.Details["output"])
		}
		t.Fatal(err)
	}
	if got := result.SelectedVersions["org.example:shared"]; got != "1.21.0" {
		t.Errorf("selected shared %q, want the server's 1.21.0", got)
	}
	core := result.VersionedGraph["fixture:core"]
	for _, version := range []string{"1.0", "1.21.0"} {
		if !containsDependencyRef(core, Ref{Module: "org.example:shared", Version: version}) {
			t.Errorf("core requires %v, want shared %s too", core, version)
		}
	}
	KeepOneJavaVersion(result)
	if len(result.Dependencies) != 2 || len(result.OtherVersions) != 3 {
		t.Errorf("dependencies %v, other versions %v", result.Dependencies, result.OtherVersions)
	}
}
