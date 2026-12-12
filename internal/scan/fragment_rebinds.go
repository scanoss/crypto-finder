// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: GPL-2.0-only

package scan

import "github.com/scanoss/reach/graphfrag"

// fragmentRebindLines is the RebindLines of a call graph rebuilt from doc:
// every function doc lists, but those recorded unread, with the lines
// recorded for it. Nil when doc records none, or its calls are not rebuilt
// with the scan's arguments (no call anchors with calls, 1.21).
func fragmentRebindLines(doc *graphfrag.GraphFragmentExport) map[string]map[string][]int {
	if !doc.ScanMetadata.RebindLines || !hasAnchoredCalls(doc) {
		return nil
	}
	out := make(map[string]map[string][]int, len(doc.Functions))
	for i := range doc.Functions {
		out[doc.Functions[i].Key] = nil
	}
	for _, r := range doc.RebindLines {
		if r.Function < 0 || r.Function >= len(doc.Functions) {
			continue
		}
		key := doc.Functions[r.Function].Key
		if r.Unread() {
			delete(out, key)
			continue
		}
		byName, ok := out[key]
		if !ok {
			continue
		}
		if byName == nil {
			byName = make(map[string][]int)
			out[key] = byName
		}
		byName[r.Name] = r.Lines
	}
	return out
}
