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

package configscan

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/scanoss/reach/configfile"
	"github.com/scanoss/reach/skip"
)

// sniffBytes is how much of a file reach reads to look for a pattern's Sniff.
const sniffBytes = 64 << 10

// commentOverrides gives, ahead of patterns, the format of each .conf file
// whose content check matches only in a comment line, as reach's sniff
// would read "# was SSLProtocol" in an nginx file as Apache.
func commentOverrides(target string, patterns []configfile.Pattern, skipper skip.SkipMatcher) []configfile.Pattern {
	root, err := filepath.EvalSymlinks(target)
	if err != nil {
		return nil
	}
	info, err := os.Stat(root)
	if err != nil {
		return nil
	}
	var out []configfile.Pattern
	visit := func(p, rel string, size int64) {
		if !strings.HasSuffix(rel, ".conf") || size > sniffBytes {
			return
		}
		data, err := os.ReadFile(p) // #nosec G304 -- a file under the root the caller scans.
		if err != nil || bytes.IndexByte(data[:min(len(data), 8192)], 0) >= 0 {
			return
		}
		plain := chooseFormat(patterns, rel, func(s string) bool { return bytes.Contains(data, []byte(s)) })
		code := chooseFormat(patterns, rel, func(s string) bool { return outsideComments(data, s) })
		if plain == code {
			return
		}
		// A file the comment-free choice cannot parse keeps the usual one.
		if _, err := configfile.Parse(code, rel, data); code != "" && err != nil {
			return
		}
		out = append(out, configfile.Pattern{Glob: escapeGlob(rel), Format: code})
	}
	if !info.IsDir() {
		visit(root, filepath.Base(root), info.Size())
		return out
	}
	if walkFiles(root, skipper, visit) != nil {
		return nil // reach reports the walk error
	}
	return out
}

// walkFiles calls visit on each regular file under root that skipper keeps,
// as reach walks it.
func walkFiles(root string, skipper skip.SkipMatcher, visit func(p, rel string, size int64)) error {
	return filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		switch {
		case err != nil:
			return nil //nolint:nilerr // reach reports what it cannot read
		case p != root && skipper != nil && skip.ShouldSkipUnder(skipper, root, p, d.IsDir()):
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		case !d.Type().IsRegular():
			return nil
		}
		fi, err := d.Info()
		if err != nil {
			return nil //nolint:nilerr // reach reports what it cannot read
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return nil //nolint:nilerr // under root by construction
		}
		visit(p, filepath.ToSlash(rel), fi.Size())
		return nil
	})
}

// chooseFormat is the format the first deciding pattern gives rel, as reach
// chooses it, with has telling whether the content holds a sniff.
func chooseFormat(patterns []configfile.Pattern, rel string, has func(string) bool) string {
	for _, p := range patterns {
		if !configfile.MatchGlob(p.Glob, rel) {
			continue
		}
		if p.Format == "" || p.Sniff == "" || has(p.Sniff) {
			return p.Format
		}
	}
	return ""
}

// outsideComments reports whether s occurs on a line that is not a comment:
// nginx, Apache, PostgreSQL and OpenSSL all start one with #.
func outsideComments(data []byte, s string) bool {
	for _, line := range bytes.Split(data, []byte("\n")) {
		if t := bytes.TrimLeft(line, " \t"); len(t) > 0 && t[0] != '#' && bytes.Contains(line, []byte(s)) {
			return true
		}
	}
	return false
}

// escapeGlob makes rel match only itself.
func escapeGlob(rel string) string {
	var b strings.Builder
	for _, r := range rel {
		if strings.ContainsRune(`*?[\`, r) {
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	return b.String()
}
