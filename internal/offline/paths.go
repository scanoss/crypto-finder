// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: GPL-2.0-only

package offline

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
)

// relativePaths consumes a miner-owned buffer. Only file_path values change:
// paths participate in finding IDs and must match the API's relative paths.
// Validate before editing so malformed input stays intact. A colon after a
// string in valid JSON identifies an object key, even inside nested arrays.
func relativePaths(raw []byte, dir string) []byte {
	if !json.Valid(raw) {
		return raw
	}
	out := raw[:0]
	last := 0
	detached := false
	for pos := 0; pos < len(raw); {
		offset := bytes.IndexByte(raw[pos:], '"')
		if offset < 0 {
			break
		}
		start := pos + offset
		pos = stringEnd(raw, start)
		if !isFilePathKey(raw[start:pos]) {
			continue
		}
		tail := bytes.TrimLeft(raw[pos:], " \t\r\n")
		if len(tail) == 0 || tail[0] != ':' {
			continue
		}
		tail = bytes.TrimLeft(tail[1:], " \t\r\n")
		if tail[0] != '"' {
			continue
		}
		start = len(raw) - len(tail)
		pos = stringEnd(raw, start)
		var path string
		if err := json.Unmarshal(raw[start:pos], &path); err != nil {
			continue
		}
		rel := workspaceRelative(dir, path)
		if rel == path {
			continue
		}
		encoded, err := json.Marshal(rel)
		if err != nil {
			continue
		}
		out = append(out, raw[last:start]...)
		// JSON escaping can make even a shorter path longer on the wire.
		// Detach before an append would overwrite unread input.
		if !detached && len(out)+len(encoded) > pos {
			detached = true
			out = bytes.Clone(out)
		}
		out = append(out, encoded...)
		last = pos
	}
	return append(out, raw[last:]...)
}

// stringEnd skips a quoted string in already validated JSON.
func stringEnd(raw []byte, start int) int {
	for i := start + 1; ; i++ {
		switch raw[i] {
		case '\\':
			i++
		case '"':
			return i + 1
		}
	}
}

func isFilePathKey(quoted []byte) bool {
	if bytes.Equal(quoted, []byte(`"file_path"`)) {
		return true
	}
	if len(quoted) <= len(`"file_path"`) || len(quoted) > 2+6*len("file_path") || !bytes.Contains(quoted, []byte(`\u`)) {
		return false
	}
	var key string
	return json.Unmarshal(quoted, &key) == nil && key == "file_path"
}

// workspaceRelative is filePath relative to dir when it is an absolute path
// inside dir; a relative path is returned slash-separated and any other
// unchanged.
func workspaceRelative(dir, filePath string) string {
	if !filepath.IsAbs(filePath) {
		return filepath.ToSlash(filePath)
	}
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return filePath
	}
	absPath, err := filepath.Abs(filePath)
	if err != nil {
		return filePath
	}
	rel, err := filepath.Rel(absDir, absPath)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return filePath
	}
	return filepath.ToSlash(rel)
}
