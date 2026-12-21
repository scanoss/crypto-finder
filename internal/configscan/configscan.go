// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

// Package configscan reports the cryptography configuration files,
// certificates and keys declare. Detectors name algorithms only: their PQC
// and classical status come from the dataset, as for code findings.
package configscan

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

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
	{Glob: "**/postgresql.conf", Format: configfile.FormatPostgreSQL},
	{Glob: "**/postgresql.auto.conf", Format: configfile.FormatPostgreSQL},
	{Glob: "**/postgres*.conf", Format: configfile.FormatPostgreSQL},
	{Glob: "**/nginx.conf", Format: configfile.FormatNginx},
	// The directory decides before the file name: nginx/conf.d/ssl.conf is nginx.
	{Glob: "**/nginx/**/*.conf", Format: configfile.FormatNginx},
	{Glob: "**/nginx/sites-available/*", Format: configfile.FormatNginx},
	{Glob: "**/nginx/sites-enabled/*", Format: configfile.FormatNginx},
	{Glob: "**/apache2/**/*.conf", Format: configfile.FormatApache},
	{Glob: "**/httpd/**/*.conf", Format: configfile.FormatApache},
	{Glob: "**/apache/**/*.conf", Format: configfile.FormatApache},
	{Glob: "**/postgresql/**/*.conf", Format: configfile.FormatPostgreSQL},
	{Glob: "**/httpd*.conf", Format: configfile.FormatApache},
	{Glob: "**/apache*.conf", Format: configfile.FormatApache},
	{Glob: "**/*default-ssl.conf", Format: configfile.FormatApache},
	{Glob: "**/*default-ssl", Format: configfile.FormatApache},
	{Glob: "**/*-default.conf", Format: configfile.FormatApache},
	{Glob: "**/sites-available/*.conf", Format: configfile.FormatApache},
	{Glob: "**/sites-enabled/*.conf", Format: configfile.FormatApache},
	{Glob: "**/*nginx*.conf", Format: configfile.FormatNginx},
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

// Scan reads target and returns one finding per file that declares crypto.
func Scan(target string, skipPatterns []string) ([]entities.Finding, []configfile.Warning, error) {
	// Site files often have no extension; other kinds of file kept beside
	// them are not sites.
	var patterns []configfile.Pattern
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
	for _, ext := range sortedKeys(sourceExt) {
		patterns = append(patterns, configfile.Pattern{Glob: "**/*" + ext})
	}
	// Any other text file holding a PEM block.
	patterns = append(patterns, configfile.Pattern{Glob: "**", Format: configfile.FormatPEM, Sniff: "-----BEGIN "})
	opts := configfile.Options{Patterns: patterns, Skip: skip.NewMatcher(skipPatterns, false)}
	entries, warnings, err := configfile.Scan(target, opts)
	if err != nil {
		return nil, warnings, err
	}
	lines := map[string][]string{}
	byFile := map[string][]entities.CryptographicAsset{}
	var order []string
	tls := map[string]*tlsSettings{}
	productGroups := map[string]bool{} // products some file sets groups for
	includes := includingFiles(entries)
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
			if a.metadata["assetType"] == "protocol" || a.metadata["algorithmPrimitive"] == "key-agree" {
				t := tls[e.File]
				if t == nil {
					t = &tlsSettings{first: e}
					tls[e.File] = t
				}
				if a.metadata["algorithmPrimitive"] == "key-agree" {
					t.groups = true
					productGroups[productOf(e.Format)] = true
				}
			}
		}
	}
	for _, file := range sortedKeys(tls) {
		// Groups set in an included file or another file of the product may
		// apply here: say nothing rather than something wrong.
		if t := tls[file]; !t.groups && !includes[file] && !productGroups[productOf(t.first.Format)] {
			if d, ok := defaultGroups(t.first); ok {
				add(t.first, d)
			}
		}
	}
	sort.Strings(order)
	out := make([]entities.Finding, 0, len(order))
	for _, f := range order {
		out = append(out, entities.Finding{FilePath: f, Language: Language, CryptographicAssets: byFile[f]})
	}
	return out, warnings, nil
}

// tlsSettings is what one file sets for TLS: its first setting, and whether
// it names key exchange groups.
type tlsSettings struct {
	first  configfile.Entry
	groups bool
}

// defaultGroups reports a file that sets TLS but no groups: the connection
// uses the library's default groups, which depend on its version.
func defaultGroups(first configfile.Entry) (declared, bool) {
	id := rule(productOf(first.Format), "", whatDefaultGroups)
	if id == "" {
		return declared{}, false
	}
	return declared{rule: id, message: "TLS set without key exchange groups in this file: the library default groups apply",
		metadata: map[string]string{"assetType": "protocol", "protocolType": "tls", "tlsGroups": "default"}}, true
}

func productOf(format string) string {
	switch format {
	case configfile.FormatOpenSSL:
		return "openssl"
	case configfile.FormatPostgreSQL:
		return "postgresql"
	case configfile.FormatNginx:
		return "nginx"
	case configfile.FormatApache:
		return "apache"
	}
	return ""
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
		Origin:   entities.OriginFile,
		ConfigEntry: &entities.ConfigEntry{
			Format: e.Format, Document: e.Document, Block: e.Block, Path: e.Path, Offset: e.Offset,
		},
		Source: "direct",
	}
	if e.Line > 0 {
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

// includingFiles are the files that pull in other files.
func includingFiles(entries []configfile.Entry) map[string]bool {
	out := map[string]bool{}
	for _, e := range entries {
		if len(e.Path) == 0 {
			continue
		}
		switch strings.ToLower(e.Path[len(e.Path)-1]) {
		case "include", ".include", "includeoptional", "include_dir", "include_if_exists":
			out[e.File] = true
		}
	}
	return out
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
		return strings.TrimSpace(ls[e.Line-1])
	}
	return e.Value
}

func itoa(n int) string { return strconv.Itoa(n) }
