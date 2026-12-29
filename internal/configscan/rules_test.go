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
	"github.com/scanoss/crypto-finder/internal/entities"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// frozenRuleIDs is every id this package emits. Adding one is fine; renaming
// or removing one breaks the triage consumers keyed on it.
var frozenRuleIDs = []string{
	"config.apache.sslciphersuite.cipher-suite",
	"config.apache.sslopensslconfcmd.cipher-suite",
	"config.apache.sslopensslconfcmd.group",
	"config.apache.sslopensslconfcmd.protocol",
	"config.apache.sslopensslconfcmd.signature",
	"config.apache.sslprotocol.protocol",
	"config.key.private-key",
	"config.nginx.ssl-ciphers.cipher-suite",
	"config.nginx.ssl-conf-command.cipher-suite",
	"config.nginx.ssl-conf-command.group",
	"config.nginx.ssl-conf-command.protocol",
	"config.nginx.ssl-conf-command.signature",
	"config.nginx.ssl-ecdh-curve.group",
	"config.nginx.ssl-protocols.protocol",
	"config.openssl.cipherstring.cipher-suite",
	"config.openssl.ciphersuites.cipher-suite",
	"config.openssl.curves.group",
	"config.openssl.groups.group",
	"config.openssl.maxprotocol.protocol",
	"config.openssl.minprotocol.protocol",
	"config.openssl.signaturealgorithms.signature",
	"config.postgresql.ssl-ciphers.cipher-suite",
	"config.postgresql.ssl-ecdh-curve.group",
	"config.postgresql.ssl-groups.group",
	"config.postgresql.ssl-max-protocol-version.protocol",
	"config.postgresql.ssl-min-protocol-version.protocol",
	"config.postgresql.ssl-tls13-ciphers.cipher-suite",
	"config.x509.certificate",
	"config.x509.public-key",
	"config.x509.signature",
}

func allRuleIDs() []string {
	ids := []string{RuleX509Certificate, RuleX509Signature, RuleX509PublicKey, RulePrivateKey}
	for _, id := range settingRules {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

func TestRuleIDsAreFrozen(t *testing.T) {
	got := allRuleIDs()
	have := map[string]bool{}
	for _, id := range got {
		have[id] = true
	}
	for _, id := range frozenRuleIDs {
		if !have[id] {
			t.Errorf("rule id %q was renamed or removed", id)
		}
	}
	if len(got) != len(frozenRuleIDs) {
		t.Errorf("%d rule ids, %d frozen: add new ids to frozenRuleIDs", len(got), len(frozenRuleIDs))
	}
}

func TestRuleIDsMatchTheSchema(t *testing.T) {
	pattern := regexp.MustCompile(`^[a-z0-9]+\.[a-z0-9]+\.[a-z0-9.-]+$`)
	seen := map[string]bool{}
	for _, id := range allRuleIDs() {
		if !pattern.MatchString(id) || !strings.HasPrefix(id, "config.") {
			t.Errorf("rule id %q: want config. and the schema's rule id pattern", id)
		}
		if seen[id] {
			t.Errorf("rule id %q used twice", id)
		}
		seen[id] = true
	}
}

func scanAssets(t *testing.T, files map[string]string) map[string][]entities.CryptographicAsset {
	t.Helper()
	dir := t.TempDir()
	for name, body := range files {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	findings, _, err := Scan(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string][]entities.CryptographicAsset{}
	for _, f := range findings {
		out[f.FilePath] = f.CryptographicAssets
	}
	return out
}

// declaredIn lists file's assets as "rule name" lines.
func declaredIn(t *testing.T, files map[string]string, file string) string {
	t.Helper()
	var b []string
	for _, a := range scanAssets(t, files)[file] {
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

// SSLProtocol reads as httpd does: "all" claims only the versions every build
// enables, "-" removes, and a word without "+" or "-" replaces the set.
func TestApacheProtocolList(t *testing.T) {
	cases := map[string]string{
		"all -SSLv3 -TLSv1 -TLSv1.1": "TLSv1.2",
		"all -SSLv3":                 "TLSv1 TLSv1.1 TLSv1.2",
		"all +TLSv1.3 -TLSv1":        "TLSv1.1 TLSv1.2 TLSv1.3",
		"-all +TLSv1.2 +TLSv1.3":     "TLSv1.2 TLSv1.3",
		"TLSv1.2 TLSv1.3":            "TLSv1.3",
		"+tlsv1.2 -SSLv2":            "TLSv1.2",
		"all -SSLv3 +DTLSv1.2":       "",
		"-all":                       "",
	}
	for value, want := range cases {
		var got []string
		for _, a := range scanAssets(t, map[string]string{"ssl.conf": "SSLProtocol " + value + "\n"})["ssl.conf"] {
			got = append(got, a.Metadata["algorithmName"])
		}
		if strings.Join(got, " ") != want {
			t.Errorf("SSLProtocol %s: got %q, want %q", value, strings.Join(got, " "), want)
		}
	}
}

func keys(t *testing.T, file, body string) []string {
	t.Helper()
	var out []string
	for _, a := range scanAssets(t, map[string]string{file: body})[file] {
		out = append(out, a.OccurrenceKey)
	}
	return out
}

// An edit elsewhere in the file keeps every key, so triage survives it.
func TestOccurrenceKeysIgnoreWhereTheSettingSits(t *testing.T) {
	before := keys(t, "nginx.conf", "http { server { ssl_ecdh_curve X25519; } server { ssl_ecdh_curve X25519; } }\n")
	after := keys(t, "nginx.conf", "# main\nhttp {\n  # tls\n  server {\n    ssl_ecdh_curve X25519;\n  }\n  server { ssl_ecdh_curve X25519; }\n}\n")
	if strings.Join(before, " ") != strings.Join(after, " ") {
		t.Errorf("keys moved with the edit: %v, then %v", before, after)
	}
	if len(before) != 2 || before[0] == before[1] {
		t.Errorf("two server blocks: want two distinct keys, got %v", before)
	}
	dup := keys(t, "postgresql.conf", "ssl_groups = 'X25519:X25519'\n")
	if len(dup) != 2 || dup[0] == dup[1] {
		t.Errorf("a repeated group: want two distinct keys, got %v", dup)
	}
}

// The directory decides a file's format; files that are not configs give nothing.
func TestConfigDirectories(t *testing.T) {
	files := map[string]string{
		"etc/nginx/sites-available/mysite":                  "server { listen 443 ssl; ssl_protocols TLSv1.1; }\n",
		"etc/apache2/sites-available/default-ssl.conf":      "<VirtualHost *:443>\n  SSLProtocol -all +TLSv1.2\n</VirtualHost>\n",
		"etc/postgresql/16/main/conf.d/tls.conf":            "ssl_min_protocol_version = 'TLSv1.2'\n",
		"etc/nginx/sites-available/backup.json":             `{"ssl_protocols": "TLSv1"}` + "\n",
		"etc/nginx/sites-available/README":                  "This site uses ssl_protocols TLSv1.3 for security; see docs.\n",
		"etc/nginx/sites-available/app.tmpl":                "server { ssl_protocols {{ .Protocols }}; ssl_ecdh_curve ${CURVES}; }\n",
		"etc/nginx/conf.d/apache-by-mistake.conf":           "<VirtualHost *:443>\n  SSLProtocol TLSv1\n</VirtualHost>\n",
		"etc/apache2/sites-available/nginx-by-mistake.conf": "server { ssl_protocols TLSv1; }\n",
		"etc/postgresql/16/main/conf.d/commented.conf":      "# ssl_min_protocol_version = 'TLSv1'\nport = 5432\n",
		"etc/nginx/sites-available/site.bak":                "server { ssl_protocols TLSv1; }\n",
		"etc/nginx/sites-available/site~":                   "server { ssl_protocols TLSv1; }\n",
		"etc/nginx/sites-available/NOTES":                   "Set these in nginx: ssl_protocols TLSv1;\n",
		// Read by content: any .conf, wherever it sits.
		"docker/conf.d/app.conf":         "server {\n  server_name ${HOST};\n  ssl_protocols TLSv1.2;\n}\n",
		"deploy/ssl.conf":                "SSLProtocol -all +TLSv1.2\n",
		"deploy/pg/tls.conf":             "ssl_min_protocol_version = 'TLSv1.2'\n",
		"conf.d/settings.conf":           `{"ssl_protocols": "TLSv1", "ssl_ciphers": "RC4-SHA"}` + "\n",
		"conf.d/howto.conf":              "Set these in nginx:\n    ssl_ciphers RC4-SHA;\n",
		"etc/dovecot/conf.d/10-ssl.conf": "ssl_protocols = !SSLv3\nssl_cipher_list = ALL:!LOW\n",
		"etc/vsftpd.conf":                "ssl_enable=YES\nssl_ciphers=HIGH\n",
		"etc/proftpd/tls.conf":           "TLSProtocol TLSv1.2\nTLSCipherSuite HIGH\n",
		// Samples and test data are not deployed.
		"examples/nginx/nginx.conf":    "server { ssl_protocols TLSv1; }\n",
		"pkg/tls/testdata/openssl.cnf": "[s]\nMinProtocol = TLSv1\n",
	}
	got := map[string]bool{}
	for file := range scanAssets(t, files) {
		got[file] = true
	}
	for _, file := range []string{"etc/nginx/sites-available/mysite", "etc/apache2/sites-available/default-ssl.conf", "etc/postgresql/16/main/conf.d/tls.conf",
		"docker/conf.d/app.conf", "deploy/ssl.conf", "deploy/pg/tls.conf"} {
		if !got[file] {
			t.Errorf("%s: not read", file)
		}
		delete(got, file)
	}
	for file := range got {
		t.Errorf("%s: reported, but it is not a config of that format", file)
	}
}
