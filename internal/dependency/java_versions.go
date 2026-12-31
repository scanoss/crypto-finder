// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: GPL-2.0-only

package dependency

// KeepOneJavaVersion keeps one version of each Java package. The modules of
// one build resolve their classpaths separately, so a build with several
// routinely holds a package at several versions, while the reachability
// request takes one per package URL. The version kept is the one the build's
// main application runs (ResolveResult.SelectedVersions, set by the Gradle
// resolver); for a package it names no version of, the highest. The others
// are listed in OtherVersions.
func KeepOneJavaVersion(result *ResolveResult) {
	keepOneVersion(result, func(a, b Dependency) bool {
		selected := result.SelectedVersions[a.Module]
		if (a.Version == selected) != (b.Version == selected) {
			return a.Version == selected
		}
		return versionLess(b.Version, a.Version)
	})
	if len(result.OtherVersions) > 0 && len(result.VersionedGraph) > 0 {
		// Without the edges only a version left out has.
		result.Graph = legacyGraphFromVersioned(result.VersionedGraph)
	}
}

// mergeSelectedVersions folds the selections of another module root into dst.
// Separate builds have no common application: the higher version wins.
func mergeSelectedVersions(dst, src map[string]string) map[string]string {
	if dst == nil && len(src) > 0 {
		dst = make(map[string]string, len(src))
	}
	for module, version := range src {
		if have, ok := dst[module]; !ok || versionLess(have, version) {
			dst[module] = version
		}
	}
	return dst
}
