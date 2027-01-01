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
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/scanoss/crypto-finder/internal/pqc"
)

// declaredIn lists file's assets as "rule name" lines.
func declaredIn(t *testing.T, files map[string]string, file string) string {
	t.Helper()
	assets := scanAssets(t, files)[file]
	b := make([]string, 0, len(assets))
	for _, a := range assets {
		b = append(b, a.Rules[0].ID+" "+a.Metadata["algorithmName"])
	}
	return strings.Join(b, "\n")
}

// Values a detector cannot name give no asset, never a made-up one.
func TestUnnamedValuesGiveNothing(t *testing.T) {
	cases := map[string]string{
		"nginx.conf":      "http { ssl_ecdh_curve auto; ssl_protocols all; }\n",
		"openssl.cnf":     "[s]\nGroups = ?*X25519MLKEM768 / ?*X25519:-X448:DEFAULT\nCurves = $ENV::G\nMinProtocol = None\nCipherString = HIGH:TLSv1.2:SSLv3:kDHEPSK:!aNULL:@SECLEVEL=2\n",
		"postgresql.conf": "ssl_min_protocol_version = ''\n",
		"ssl.conf":        "SSLProtocol +TLSv1.2 -TLSv1.0\nSSLCipherSuite \"ECDHE-RSA-AES128-GCM-SHA256:HIGH\"\n",
	}
	want := map[string]string{
		"nginx.conf":      "",
		"openssl.cnf":     "config.openssl.groups.group X25519MLKEM768\nconfig.openssl.groups.group X25519",
		"postgresql.conf": "",
		"ssl.conf":        "config.apache.sslciphersuite.cipher-suite ECDHE-RSA-AES128-GCM-SHA256",
	}
	for file, body := range cases {
		if got := declaredIn(t, map[string]string{file: body}, file); got != want[file] {
			t.Errorf("%s: got\n%s\nwant\n%s", file, got, want[file])
		}
	}
}

// Only a classical group listed beside a hybrid is marked as its fallback.
func TestHybridOfferedMarksTheClassicalFallback(t *testing.T) {
	assertFallbacks(t, map[string]string{
		"openssl.cnf": "[s]\nGroups = X25519MLKEM768:X25519:prime256v1\n",
		"nginx.conf":  "http { ssl_ecdh_curve secp384r1; }\n",
	}, map[string]string{"X25519MLKEM768": "", "X25519": "true", "prime256v1": "true", "secp384r1": ""})
}

// assertFallbacks checks every group detected and its hybridOffered mark.
func assertFallbacks(t *testing.T, files, want map[string]string) {
	t.Helper()
	got := map[string]string{}
	for _, assets := range scanAssets(t, files) {
		for _, a := range assets {
			got[a.Metadata["algorithmName"]] = a.Metadata["hybridOffered"]
		}
	}
	if len(got) != len(want) {
		t.Errorf("detected %v, want %v", got, want)
	}
	for name, w := range want {
		if g, ok := got[name]; !ok || g != w {
			t.Errorf("%s: detected %v, hybridOffered %q, want %q", name, ok, g, w)
		}
	}
}

// A group names a curve; its family tells the dataset it exchanges keys.
func TestGroupsCarryTheirFamily(t *testing.T) {
	got := map[string]string{}
	for _, a := range scanAssets(t, map[string]string{
		"openssl.cnf": "[s]\nGroups = X25519MLKEM768:X25519:ffdhe2048:brainpoolP999\n",
	}) {
		for _, x := range a {
			got[x.Metadata["algorithmName"]] = x.Metadata["algorithmFamily"]
		}
	}
	want := map[string]string{"X25519MLKEM768": "", "X25519": "ECDH", "ffdhe2048": "DH", "brainpoolP999": ""}
	for name, w := range want {
		if got[name] != w {
			t.Errorf("%s: algorithmFamily %q, want %q", name, got[name], w)
		}
	}
}

// A group, curve or key size written in a file dates its own finding.
func TestConfigFindingsKeepWhatDatesThem(t *testing.T) {
	assets := scanAssets(t, map[string]string{
		"openssl.cnf": "[s]\nGroups = X25519:prime256v1:secp384r1:ffdhe2048\nCipherString = AES128-SHA:ECDHE-RSA-AES128-GCM-SHA256\n",
	})["openssl.cnf"]
	got := map[string]string{}
	var classifier pqc.Refresher
	for i := range assets {
		c := classifier.Current(&assets[i])
		if c == nil || c.NIST == nil {
			t.Fatalf("%v: no NIST status", assets[i].Metadata)
		}
		got[assets[i].Metadata["algorithmName"]] = strings.TrimSpace(fmt.Sprintf("%d %s %s", c.Deadline, c.NIST.Status, c.NIST.Basis))
	}
	want := map[string]string{
		"X25519": "2030 undated", "prime256v1": "2027 deprecated exact", "secp384r1": "2028 approved exact", "ffdhe2048": "2028 approved exact",
		"AES128-SHA": "2030 disallowed exact", "ECDHE-RSA-AES128-GCM-SHA256": "2027 deprecated inferred",
	}
	if !maps.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

// A removed (-) hybrid enables nothing, so the classical groups are not its fallback.
func TestRemovedHybridMarksNoFallback(t *testing.T) {
	assertFallbacks(t, map[string]string{"openssl.cnf": "[s]\nGroups = X25519:secp256r1:-X25519MLKEM768\n"},
		map[string]string{"X25519": "", "secp256r1": ""})
}

// A suite fragment such as ECDHE-RSA names no suite.
func TestSuiteFragmentsAreNotSuites(t *testing.T) {
	got := declaredIn(t, map[string]string{"nginx.conf": "http { ssl_ciphers ECDHE-RSA:RSA-SHA256:ECDHE-RSA-AES128-GCM-SHA256; }\n"}, "nginx.conf")
	if got != "config.nginx.ssl-ciphers.cipher-suite ECDHE-RSA-AES128-GCM-SHA256" {
		t.Errorf("got\n%s", got)
	}
}

// A post-quantum group, or one the dataset does not know, is no classical fallback.
func TestPostQuantumGroupIsNoFallback(t *testing.T) {
	assertFallbacks(t, map[string]string{"openssl.cnf": "[s]\nGroups = X25519MLKEM768:MLKEM768:p256_mlkem768:frodo640aes:X25519\n"},
		map[string]string{"X25519MLKEM768": "", "MLKEM768": "", "p256_mlkem768": "", "frodo640aes": "", "X25519": "true"})
}

// Signature schemes in sig+hash form and quoted pass-through arguments are read.
func TestSigHashAndQuotedConfCommand(t *testing.T) {
	files := map[string]string{
		"openssl.cnf": "[s]\nSignatureAlgorithms = ECDSA+SHA256:ed25519\n",
		"ssl.conf":    "SSLOpenSSLConfCmd Curves \"X25519:P-256\"\n",
	}
	if got := declaredIn(t, files, "openssl.cnf"); got != "config.openssl.signaturealgorithms.signature ECDSA+SHA256\nconfig.openssl.signaturealgorithms.signature ed25519" {
		t.Errorf("openssl.cnf: got\n%s", got)
	}
	if got := declaredIn(t, files, "ssl.conf"); got != "config.apache.sslopensslconfcmd.group X25519\nconfig.apache.sslopensslconfcmd.group P-256" {
		t.Errorf("ssl.conf: got\n%s", got)
	}
}

// Cipher lists split on colons, commas and spaces; Apache's leading word is a
// protocol only when httpd accepts it as one.
func TestCipherListSeparators(t *testing.T) {
	const a, b = "ECDHE-ECDSA-AES128-GCM-SHA256", "ECDHE-RSA-AES128-GCM-SHA256"
	files := map[string]string{
		"nginx.conf":           "http { ssl_ciphers '" + a + " " + b + "'; }\n",
		"etc/nginx/comma.conf": "http { ssl_ciphers " + a + "," + b + "; }\n",
		"ssl.conf":             "SSLCipherSuite " + a + " " + b + "\nSSLCipherSuite SSL " + a + "\n",
		"etc/nginx/cmd.conf":   "http { ssl_conf_command CipherString \"" + a + " " + b + "\"; }\n",
	}
	got := scanAssets(t, files)
	for file, want := range map[string]int{"nginx.conf": 2, "etc/nginx/comma.conf": 2, "ssl.conf": 3, "etc/nginx/cmd.conf": 2} {
		if len(got[file]) != want {
			t.Errorf("%s: %d suites, want %d", file, len(got[file]), want)
		}
		for _, x := range got[file] {
			if n := x.Metadata["algorithmName"]; n != a && n != b {
				t.Errorf("%s: suite %q", file, n)
			}
		}
	}
}

// default.conf is read as nginx by name when it sets no version, however its
// blocks are spaced.
func TestDefaultConfWithoutVersionsIsNginx(t *testing.T) {
	files := map[string]string{"d/default.conf": "server\n{\n  ssl_ecdh_curve X25519;\n}\n"}
	if got := declaredIn(t, files, "d/default.conf"); got != "config.nginx.ssl-ecdh-curve.group X25519" {
		t.Errorf("got %q", got)
	}
}

// A scan of nginx/, of one of its subfolders, of one file in it or of its parent reads a
// file that only passes settings through as nginx, before the Apache
// sites-available fallback.
func TestScanOfNginxRootReadsConfCommand(t *testing.T) {
	const body = "server { ssl_conf_command Ciphersuites TLS_AES_256_GCM_SHA384; }\n"
	for _, tc := range []struct{ file, target string }{
		{"nginx/conf.d/tls13.conf", "nginx"},
		{"nginx/conf.d/tls13.conf", "nginx/conf.d"},
		{"nginx/sites-available/x.conf", "nginx"},
		{"nginx/sites-available/x.conf", "nginx/sites-available/x.conf"},
		{"etc/nginx/conf.d/tls13.conf", "etc"},
		{"etc/nginx/sites-available/x.conf", "etc"},
	} {
		dir := t.TempDir()
		p := filepath.Join(dir, filepath.FromSlash(tc.file))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		findings, _, err := Scan(filepath.Join(dir, filepath.FromSlash(tc.target)), nil)
		if err != nil {
			t.Fatal(err)
		}
		if len(findings) != 1 || len(findings[0].CryptographicAssets) != 1 ||
			findings[0].CryptographicAssets[0].Rules[0].ID != "config.nginx.ssl-conf-command.cipher-suite" {
			t.Errorf("%s scanned from %s: findings %+v", tc.file, tc.target, findings)
		}
	}
}

// A PostgreSQL file holding only ssl_ciphers stays PostgreSQL, though nginx
// uses the same directive.
func TestPostgreSQLFolderBeforeContent(t *testing.T) {
	for _, target := range []string{"etc", "etc/postgresql"} {
		dir := t.TempDir()
		p := filepath.Join(dir, "etc", "postgresql", "16", "main", "conf.d", "ssl.conf")
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("ssl_ciphers = 'ECDHE-RSA-AES128-GCM-SHA256'\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		findings, _, err := Scan(filepath.Join(dir, filepath.FromSlash(target)), nil)
		if err != nil {
			t.Fatal(err)
		}
		if len(findings) != 1 || findings[0].CryptographicAssets[0].Rules[0].ID != "config.postgresql.ssl-ciphers.cipher-suite" {
			t.Errorf("scan of %s: findings %+v", target, findings)
		}
	}
}

// Quotes around an Apache cipher list or a passed-through command, OpenSSL's
// ? before a signature scheme and ; between suites do not hide a name.
func TestQuotedListsAndSeparators(t *testing.T) {
	files := map[string]string{
		"ssl.conf": "SSLCipherSuite TLSv1.3 \"TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256\"\n" +
			"SSLCipherSuite SSL \"ECDHE-ECDSA-AES256-GCM-SHA384 ECDHE-ECDSA-AES128-GCM-SHA256\"\n" +
			"SSLOpenSSLConfCmd \"SignatureAlgorithms\" \"RSA+SHA384:ECDSA+SHA256\"\n",
		"openssl.cnf": "[s]\nSignatureAlgorithms = ECDSA+SHA256:?mldsa65:rsa_pss_pss_sha256\nCipherString = AES128-SHA;AES256-SHA\n",
	}
	want := map[string]string{
		"ssl.conf": "config.apache.sslciphersuite.cipher-suite TLS_CHACHA20_POLY1305_SHA256\n" +
			"config.apache.sslciphersuite.cipher-suite TLS_AES_128_GCM_SHA256\n" +
			"config.apache.sslciphersuite.cipher-suite ECDHE-ECDSA-AES256-GCM-SHA384\n" +
			"config.apache.sslciphersuite.cipher-suite ECDHE-ECDSA-AES128-GCM-SHA256\n" +
			"config.apache.sslopensslconfcmd.signature RSA+SHA384\n" +
			"config.apache.sslopensslconfcmd.signature ECDSA+SHA256",
		"openssl.cnf": "config.openssl.signaturealgorithms.signature ECDSA+SHA256\n" +
			"config.openssl.signaturealgorithms.signature mldsa65\n" +
			"config.openssl.signaturealgorithms.signature rsa_pss_pss_sha256\n" +
			"config.openssl.cipherstring.cipher-suite AES128-SHA\n" +
			"config.openssl.cipherstring.cipher-suite AES256-SHA",
	}
	for file, w := range want {
		if got := declaredIn(t, files, file); got != w {
			t.Errorf("%s: got\n%s\nwant\n%s", file, got, w)
		}
	}
}
