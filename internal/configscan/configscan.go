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

// Package configscan reports the cryptography configuration files,
// certificates and keys declare. Detectors name algorithms only: their PQC
// and classical status come from the dataset, as for code findings.
package configscan

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/scanoss/reach/configfile"
	"github.com/scanoss/reach/skip"

	"github.com/scanoss/crypto-finder/internal/entities"
)

// Language is the language of findings read from configuration files.
const Language = "config"

// Patterns are the files read; earlier patterns win, and source files are
// never sniffed for PEM blocks: a key written in code is code.
var Patterns = []configfile.Pattern{
	// Certificates and keys first: one under nginx/ is still a certificate.
	{Glob: "**/*.pem", Format: configfile.FormatPEM},
	{Glob: "**/*.crt", Format: configfile.FormatPEM},
	{Glob: "**/*.cer", Format: configfile.FormatPEM},
	{Glob: "**/*.key", Format: configfile.FormatPEM},
	{Glob: "**/*.der", Format: configfile.FormatDER},
	{Glob: "**/openssl*.cnf", Format: configfile.FormatOpenSSL},
	// The directory decides before the file name: nginx/conf.d/postgres-proxy.conf is nginx.
	{Glob: "**/nginx/**/*.conf", Format: configfile.FormatNginx},
	{Glob: "**/nginx/sites-available/*", Format: configfile.FormatNginx},
	{Glob: "**/nginx/sites-enabled/*", Format: configfile.FormatNginx},
	{Glob: "**/apache2/**/*.conf", Format: configfile.FormatApache},
	{Glob: "**/httpd/**/*.conf", Format: configfile.FormatApache},
	{Glob: "**/apache/**/*.conf", Format: configfile.FormatApache},
	{Glob: "**/postgresql/**/*.conf", Format: configfile.FormatPostgreSQL},
	{Glob: "**/nginx.conf", Format: configfile.FormatNginx},
	{Glob: "**/postgresql.conf", Format: configfile.FormatPostgreSQL},
	{Glob: "**/postgresql.auto.conf", Format: configfile.FormatPostgreSQL},
	// A product in the name decides before a generic suffix: nginx-default.conf is nginx.
	{Glob: "**/*nginx*.conf", Format: configfile.FormatNginx},
	{Glob: "**/httpd*.conf", Format: configfile.FormatApache},
	{Glob: "**/apache*.conf", Format: configfile.FormatApache},
	{Glob: "**/postgres*.conf", Format: configfile.FormatPostgreSQL},
	{Glob: "**/*default-ssl.conf", Format: configfile.FormatApache},
	{Glob: "**/*default-ssl", Format: configfile.FormatApache},
	{Glob: "**/*-default.conf", Format: configfile.FormatApache},
	{Glob: "**/sites-available/*.conf", Format: configfile.FormatApache},
	{Glob: "**/sites-enabled/*.conf", Format: configfile.FormatApache},
	{Glob: "**/default.conf", Format: configfile.FormatNginx},
	// Any other .conf is read by what it holds: ssl.conf and conf.d/ are used
	// by both Apache and nginx.
	{Glob: "**/*.conf", Format: configfile.FormatPostgreSQL, Sniff: "ssl_min_protocol_version"},
	{Glob: "**/*.conf", Format: configfile.FormatApache, Sniff: "SSLCipherSuite"},
	{Glob: "**/*.conf", Format: configfile.FormatApache, Sniff: "SSLProtocol"},
	{Glob: "**/*.conf", Format: configfile.FormatApache, Sniff: "SSLOpenSSLConfCmd"},
	{Glob: "**/*.conf", Format: configfile.FormatNginx, Sniff: "ssl_protocols"},
	{Glob: "**/*.conf", Format: configfile.FormatNginx, Sniff: "ssl_ciphers"},
	// java.security is left out: its disabledAlgorithms lists what Java
	// forbids, which read as assets would be crypto in use.
}

var sourceExt = map[string]bool{".go": true, ".java": true, ".kt": true, ".scala": true, ".py": true, ".js": true,
	".mjs": true, ".cjs": true, ".ts": true, ".tsx": true, ".jsx": true, ".rs": true, ".rb": true, ".c": true,
	".h": true, ".cc": true, ".cpp": true, ".hpp": true, ".cs": true, ".php": true, ".swift": true, ".m": true}

// anyTextFile finds a PEM block in a file no other pattern names.
var anyTextFile = configfile.Pattern{Glob: "**", Format: configfile.FormatPEM, Sniff: "-----BEGIN "}

// scanPatterns is every pattern Scan applies, in order.
func scanPatterns() []configfile.Pattern {
	// Sample and test files are not what a deployment uses.
	patterns := []configfile.Pattern{{Glob: "**/examples/**"}, {Glob: "**/testdata/**"}}
	// Site files often have no extension; other kinds of file kept beside
	// them are not sites.
	for _, ext := range []string{"json", "yaml", "yml", "md", "rst", "txt", "toml", "tmpl", "j2", "erb", "sh", "html", "js", "py", "xml", "csv", "log"} {
		patterns = append(patterns, configfile.Pattern{Glob: "**/nginx/sites-*/*." + ext})
	}
	for _, name := range []string{"README*", "LICENSE*", "COPYING*", "NOTICE*", "CHANGELOG*", "AUTHORS*", "Makefile", "Dockerfile*", ".*",
		"*.bak", "*~", "*.dpkg-*", "*.orig", "*.save", "*.swp", "*.old", "*.backup", "*.disabled", "*.rej"} {
		patterns = append(patterns, configfile.Pattern{Glob: "**/nginx/sites-*/" + name})
	}
	// An extensionless certificate beside the sites, such as fullchain.
	patterns = append(patterns, configfile.Pattern{Glob: "**/nginx/sites-*/*", Format: configfile.FormatPEM, Sniff: "-----BEGIN "})
	patterns = append(patterns, Patterns...)
	// Prose quotes certificates as examples.
	for _, ext := range []string{"md", "rst", "txt"} {
		patterns = append(patterns, configfile.Pattern{Glob: "**/*." + ext})
	}
	for _, ext := range sortedKeys(sourceExt) {
		patterns = append(patterns, configfile.Pattern{Glob: "**/*" + ext})
	}
	return append(patterns, anyTextFile)
}

// MayRead reports whether Scan may read the file at rel (slash-separated,
// relative to the scan target) judging by its path alone. A file only the
// PEM search of any text file finds is not one: no name tells it apart.
func MayRead(rel string) bool {
	for _, p := range scanPatterns() {
		if p == anyTextFile {
			return false
		}
		if configfile.MatchGlob(p.Glob, rel) {
			return p.Format != ""
		}
	}
	return false
}

// Scan reads target and returns one finding per file that declares crypto.
// maxAssetsPerFile is far above any real file (a CA bundle declares a few
// hundred): beyond it the file is generated or hostile and is skipped.
const maxAssetsPerFile = 20000

func Scan(target string, skipPatterns []string) ([]entities.Finding, []configfile.Warning, error) {
	patterns := scanPatterns()
	opts := configfile.Options{Patterns: patterns, Skip: skip.NewMatcher(skipPatterns, false)}
	entries, warnings, err := configfile.Scan(target, opts)
	if err != nil {
		return nil, warnings, err
	}
	lines := map[string][]string{}
	byFile := map[string][]entities.CryptographicAsset{}
	var order []string
	seen := map[string]int{}
	add := func(e configfile.Entry, a declared) {
		if _, ok := byFile[e.File]; !ok {
			order = append(order, e.File)
		}
		asset := toAsset(target, e, a, lines)
		id := occurrenceIdentity(e, a)
		seen[id]++
		asset.OccurrenceKey = occurrenceKey(id, seen[id])
		byFile[e.File] = append(byFile[e.File], asset)
	}
	for _, group := range groupObjects(entries) {
		for _, a := range detect(group) {
			if a.rule == "" {
				continue
			}
			e := group[0]
			if a.entry != nil {
				e = *a.entry
			}
			add(e, a)
		}
	}
	sort.Strings(order)
	out := make([]entities.Finding, 0, len(order))
	for _, f := range order {
		if len(byFile[f]) > maxAssetsPerFile {
			warnings = append(warnings, configfile.Warning{File: f, Reason: fmt.Sprintf("declares %d assets, more than %d", len(byFile[f]), maxAssetsPerFile)})
			continue
		}
		out = append(out, entities.Finding{FilePath: f, Language: Language, CryptographicAssets: byFile[f]})
	}
	return out, warnings, nil
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// groupObjects returns settings one by one and a certificate's or key's
// attributes together.
func groupObjects(entries []configfile.Entry) [][]configfile.Entry {
	var out [][]configfile.Entry
	for i := 0; i < len(entries); {
		e := entries[i]
		j := i + 1
		if e.Block != "" {
			for j < len(entries) && entries[j].File == e.File && entries[j].Block == e.Block && entries[j].Path[0] == e.Path[0] {
				j++
			}
		}
		out = append(out, entries[i:j])
		i = j
	}
	return out
}

// declared is one asset a detector found.
type declared struct {
	rule     string
	message  string
	metadata map[string]string
	entry    *configfile.Entry // the entry it comes from, when not the group's first
	identity string            // extra identity for the occurrence key (a fingerprint)
}

func toAsset(target string, e configfile.Entry, d declared, lines map[string][]string) entities.CryptographicAsset {
	md := map[string]string{"api": strings.Join(e.Path, "."), "library": "config:" + e.Format}
	for k, v := range d.metadata {
		md[k] = v
	}
	a := entities.CryptographicAsset{
		StartLine: e.Line, EndLine: e.Line,
		Match:    matchOf(target, e, lines),
		Rules:    []entities.RuleInfo{{ID: d.rule, Message: d.message, Severity: "INFO"}},
		Status:   "pending",
		Metadata: md,
		Origin:   entities.OriginConfig,
		ConfigEntry: &entities.ConfigEntry{
			Format: e.Format, Document: e.Document, Block: e.Block, Path: e.Path, Offset: e.Offset,
		},
		Source: "direct",
	}
	// A column only where the value sits on one line and its column is known.
	if e.Line > 0 && e.Column > 0 && !strings.Contains(e.Value, "\n") {
		a.StartCol = e.Column
		a.EndCol = e.Column + len(e.Value)
	}
	return a
}

// occurrenceIdentity is what one declared asset is, never where it sits in
// the file, so an edit elsewhere in the file keeps its key: file, setting
// path, rule, the name it declares, and the certificate or key fingerprint.
// A PEM block index stands in only for an object with no fingerprint.
func occurrenceIdentity(e configfile.Entry, d declared) string {
	block := ""
	if d.identity == "" {
		block = e.Block
	}
	return strings.Join([]string{"config/1", e.File, e.Format, itoa(e.Document), block, strings.Join(e.Path, "\x1f"), d.rule,
		d.metadata["algorithmName"] + d.metadata["protocolVersion"] + d.metadata["protocolCipherSuites"], d.identity}, "\x00")
}

// occurrenceKey keys the nth asset of one identity in the file: two server
// blocks setting the same group are its first and second occurrence.
func occurrenceKey(identity string, nth int) string {
	sum := sha256.Sum256([]byte(identity + "\x00" + itoa(nth)))
	return "cfg1:" + hex.EncodeToString(sum[:12])
}

func matchOf(target string, e configfile.Entry, cache map[string][]string) string {
	if e.Line == 0 {
		return e.Format + " " + e.Path[0]
	}
	ls, ok := cache[e.File]
	if !ok {
		root := target
		if fi, err := os.Stat(target); err == nil && !fi.IsDir() {
			root = filepath.Dir(target)
		}
		data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(e.File))) // #nosec G304 -- under the scan target
		if err == nil {
			ls = strings.Split(string(data), "\n")
		}
		cache[e.File] = ls
	}
	if e.Line-1 < len(ls) {
		return excerpt(ls[e.Line-1], e.Column)
	}
	return excerpt(e.Value, 1)
}

// maxMatch bounds a match: every asset of a line repeats it.
const maxMatch = 256

// excerpt is the line, or the maxMatch bytes of it from the value's column.
func excerpt(line string, column int) string {
	line = strings.TrimSpace(line)
	if len(line) <= maxMatch {
		return line
	}
	start := min(max(column-1, 0), len(line)-maxMatch)
	for start > 0 && !utf8.RuneStart(line[start]) {
		start--
	}
	end := start + maxMatch
	for end < len(line) && !utf8.RuneStart(line[end]) {
		end--
	}
	return line[start:end]
}

func itoa(n int) string { return strconv.Itoa(n) }
