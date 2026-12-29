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
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/scanoss/crypto-finder/internal/entities"
)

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
	assets := scanAssets(t, map[string]string{file: body})[file]
	out := make([]string, 0, len(assets))
	for _, a := range assets {
		out = append(out, a.OccurrenceKey)
	}
	return out
}

// An edit elsewhere in the file keeps every key, so triage survives it.
func TestOccurrenceKeysIgnoreWhereTheSettingSits(t *testing.T) {
	before := keys(t, "nginx.conf", "http { server { ssl_protocols TLSv1.2; } server { ssl_protocols TLSv1.2; } }\n")
	after := keys(t, "nginx.conf", "# main\nhttp {\n  # tls\n  server {\n    ssl_protocols TLSv1.2;\n  }\n  server { ssl_protocols TLSv1.2; }\n}\n")
	if strings.Join(before, " ") != strings.Join(after, " ") {
		t.Errorf("keys moved with the edit: %v, then %v", before, after)
	}
	if len(before) != 2 || before[0] == before[1] {
		t.Errorf("two server blocks: want two distinct keys, got %v", before)
	}
	dup := keys(t, "nginx.conf", "http { ssl_protocols TLSv1.2 TLSv1.2; }\n")
	if len(dup) != 2 || dup[0] == dup[1] {
		t.Errorf("a repeated version: want two distinct keys, got %v", dup)
	}
}

// The directory decides a file's format; files that are not configs give nothing.
func TestConfigDirectories(t *testing.T) {
	files := map[string]string{
		"etc/nginx/sites-available/mysite":             "server { listen 443 ssl; ssl_protocols TLSv1.1; }\n",
		"etc/apache2/sites-available/default-ssl.conf": "<VirtualHost *:443>\n  SSLProtocol -all +TLSv1.2\n</VirtualHost>\n",
		"etc/postgresql/16/main/conf.d/tls.conf":       "ssl_min_protocol_version = 'TLSv1.2'\n",
		"etc/nginx/sites-available/backup.json":        `{"ssl_protocols": "TLSv1"}` + "\n",
		"etc/nginx/sites-available/README":             "This site uses ssl_protocols TLSv1.3 for security; see docs.\n",
		"etc/nginx/sites-available/app.tmpl":           "server { ssl_protocols {{ .Protocols }}; ssl_ecdh_curve ${CURVES}; }\n",
		"etc/postgresql/16/main/conf.d/commented.conf": "# ssl_min_protocol_version = 'TLSv1'\nport = 5432\n",
		"etc/nginx/sites-available/site.bak":           "server { ssl_protocols TLSv1; }\n",
		"etc/nginx/sites-available/site~":              "server { ssl_protocols TLSv1; }\n",
		"etc/nginx/sites-available/NOTES":              "Set these in nginx: ssl_protocols TLSv1;\n",
		// Read by content: any .conf, wherever it sits, even in the other's folder.
		"etc/nginx/conf.d/apache-by-mistake.conf":           "<VirtualHost *:443>\n  SSLProtocol TLSv1\n</VirtualHost>\n",
		"etc/apache2/sites-available/nginx-by-mistake.conf": "server { ssl_protocols TLSv1; }\n",
		"docker/conf.d/app.conf":                            "server {\n  server_name ${HOST};\n  ssl_protocols TLSv1.2;\n}\n",
		"deploy/ssl.conf":                                   "SSLProtocol -all +TLSv1.2\n",
		"deploy/pg/tls.conf":                                "ssl_min_protocol_version = 'TLSv1.2'\n",
		"deploy/sites-available/app.conf":                   "server { listen 443 ssl; ssl_protocols TLSv1.2 TLSv1.3; }\n",
		"deploy/site-default.conf":                          "server { ssl_protocols TLSv1.2; }\n",
		"docker/default.conf":                               "<VirtualHost *:443>\n  SSLProtocol -all +TLSv1.2\n</VirtualHost>\n",
		"conf.d/pg.conf":                                    "ssl = on\nssl_max_protocol_version = 'TLSv1.3'\nssl_ciphers = 'HIGH'\n",
		"conf.d/settings.conf":                              `{"ssl_protocols": "TLSv1", "ssl_ciphers": "RC4-SHA"}` + "\n",
		"conf.d/howto.conf":                                 "Set these in nginx:\n    ssl_ciphers RC4-SHA;\n",
		"etc/dovecot/conf.d/10-ssl.conf":                    "ssl_protocols = !SSLv3\nssl_cipher_list = ALL:!LOW\n",
		"etc/vsftpd.conf":                                   "ssl_enable=YES\nssl_ciphers=HIGH\n",
		"etc/proftpd/tls.conf":                              "TLSProtocol TLSv1.2\nTLSCipherSuite HIGH\n",
		// Samples and test data are not deployed.
		"examples/nginx/nginx.conf":    "server { ssl_protocols TLSv1; }\n",
		"pkg/tls/testdata/openssl.cnf": "[s]\nMinProtocol = TLSv1\n",
	}
	got := map[string]bool{}
	for file := range scanAssets(t, files) {
		got[file] = true
	}
	for _, file := range []string{
		"etc/nginx/sites-available/mysite", "etc/apache2/sites-available/default-ssl.conf", "etc/postgresql/16/main/conf.d/tls.conf",
		"docker/conf.d/app.conf", "deploy/ssl.conf", "deploy/pg/tls.conf",
		"deploy/sites-available/app.conf", "deploy/site-default.conf", "docker/default.conf", "conf.d/pg.conf",
		"etc/nginx/conf.d/apache-by-mistake.conf", "etc/apache2/sites-available/nginx-by-mistake.conf",
	} {
		if !got[file] {
			t.Errorf("%s: not read", file)
		}
		delete(got, file)
	}
	for file := range got {
		t.Errorf("%s: reported, but it is not a config of that format", file)
	}
}

// A long line gives a bounded match, and a file declaring too much is skipped.
func TestReportSizeIsBounded(t *testing.T) {
	versions := strings.Repeat("TLSv1.2 ", 2000)
	got := scanAssets(t, map[string]string{"nginx.conf": "http { ssl_protocols " + versions + "; }\n"})["nginx.conf"]
	if len(got) != 2000 {
		t.Fatalf("%d assets, want 2000", len(got))
	}
	for _, a := range got {
		if len(a.Match) > maxMatch {
			t.Fatalf("match of %d bytes", len(a.Match))
		}
	}
	many := strings.Repeat("ssl_protocols TLSv1.2 TLSv1.3;\n", maxAssetsPerFile/2+1)
	if got := scanAssets(t, map[string]string{"nginx.conf": "http {\n" + many + "}\n"})["nginx.conf"]; len(got) != 0 {
		t.Errorf("%d assets from an oversized file, want none", len(got))
	}
}

// A long indented line keeps the value's start in its match.
func TestLongMatchStartsAtTheValue(t *testing.T) {
	line := "        ssl_protocols TLSv1.2" + strings.Repeat(" TLSv1.3", 60) + ";"
	if got := excerpt(line, 23); !strings.HasPrefix(got, "TLSv1.2 ") || len(got) != maxMatch {
		t.Errorf("excerpt starts %q, length %d", got[:16], len(got))
	}
}

// A name both products use is parsed by its content, and so is a PostgreSQL file
// that sets only the maximum version.
func TestSharedNamesReadByContent(t *testing.T) {
	files := map[string]string{
		"deploy/sites-available/app.conf": "server { listen 443 ssl; ssl_protocols TLSv1.2 TLSv1.3; }\n",
		"deploy/site-default.conf":        "server { ssl_protocols TLSv1.2; }\n",
		"docker/default.conf":             "<VirtualHost *:443>\n  SSLProtocol -all +TLSv1.2\n</VirtualHost>\n",
		"conf.d/pg.conf":                  "ssl = on\nssl_max_protocol_version = 'TLSv1.3'\nssl_ciphers = 'HIGH'\n",
		"x/sites-enabled/x.conf":          "<virtualhost *:443>\n  sslprotocol -all +TLSv1.2\n</virtualhost>\n",
	}
	want := map[string]string{
		"deploy/sites-available/app.conf": "config.nginx.ssl-protocols.protocol TLSv1.2,config.nginx.ssl-protocols.protocol TLSv1.3",
		"deploy/site-default.conf":        "config.nginx.ssl-protocols.protocol TLSv1.2",
		"docker/default.conf":             "config.apache.sslprotocol.protocol TLSv1.2",
		"conf.d/pg.conf":                  "config.postgresql.ssl-max-protocol-version.protocol TLSv1.3",
		"x/sites-enabled/x.conf":          "config.apache.sslprotocol.protocol TLSv1.2",
	}
	got := scanAssets(t, files)
	for file, w := range want {
		var ids []string
		for _, a := range got[file] {
			ids = append(ids, a.Rules[0].ID+" "+a.Metadata["algorithmName"])
		}
		if g := strings.Join(ids, ","); g != w {
			t.Errorf("%s: got %q, want %q", file, g, w)
		}
	}
}

// A scan of an nginx/ or apache2/ directory itself reads what its directory
// decides; a backup beside the sites stays unread.
func TestScanRootDirectoryDecidesTheFormat(t *testing.T) {
	cases := map[string]map[string]string{
		"nginx": {
			"sites-available/mysite": "server { listen 443 ssl; ssl_protocols TLSv1.2; }\n",
			"sites-enabled/site.bak": "server { ssl_protocols TLSv1; }\n",
		},
		"apache2": {"mods-enabled/ssl.conf": "<ifmodule mod_ssl.c>\n  sslprotocol -all +TLSv1.3\n</ifmodule>\n"},
	}
	want := map[string]string{
		"nginx":   "sites-available/mysite config.nginx.ssl-protocols.protocol TLSv1.2",
		"apache2": "mods-enabled/ssl.conf config.apache.sslprotocol.protocol TLSv1.3",
	}
	for dir, files := range cases {
		root := filepath.Join(t.TempDir(), dir)
		for name, body := range files {
			p := filepath.Join(root, filepath.FromSlash(name))
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		findings, _, err := Scan(root, nil)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, f := range findings {
			for _, a := range f.CryptographicAssets {
				got = append(got, f.FilePath+" "+a.Rules[0].ID+" "+a.Metadata["algorithmName"])
			}
		}
		if g := strings.Join(got, ","); g != want[dir] {
			t.Errorf("scan of %s/: got %q, want %q", dir, g, want[dir])
		}
	}
}

// Only the root's own product directory decides; a product file name or a
// file another product's content check claims keeps its format.
func TestScanRootKeepsProductFileNames(t *testing.T) {
	cases := []struct {
		root  string
		files map[string]string
		want  string
	}{
		{"apache/kafka", map[string]string{
			"docker/nginx.conf":      "server { ssl_protocols TLSv1.2; }\n",
			"docker/postgresql.conf": "ssl_min_protocol_version = 'TLSv1.2'\n",
			"docker/site.conf":       "server { ssl_protocols TLSv1.3; }\n",
		}, "docker/nginx.conf config.nginx.ssl-protocols.protocol,docker/postgresql.conf config.postgresql.ssl-min-protocol-version.protocol,docker/site.conf config.nginx.ssl-protocols.protocol"},
		{"nginx", map[string]string{
			"db/postgresql.conf": "ssl_min_protocol_version = 'TLSv1.2'\n",
			"web/httpd.conf":     "SSLProtocol TLSv1.2\n",
			"misc/ssl.conf":      "SSLProtocol -all +TLSv1.2\n",
			"misc/pg-test.conf":  "ssl_min_protocol_version = 'TLSv1.3'\n",
		}, "db/postgresql.conf config.postgresql.ssl-min-protocol-version.protocol,misc/pg-test.conf config.postgresql.ssl-min-protocol-version.protocol,misc/ssl.conf config.apache.sslprotocol.protocol,web/httpd.conf config.apache.sslprotocol.protocol"},
		{"apache2/mods-enabled", map[string]string{
			"ssl.conf": "<ifmodule mod_ssl.c>\n  sslprotocol -all +TLSv1.3\n</ifmodule>\n",
		}, "ssl.conf config.apache.sslprotocol.protocol"},
	}
	for _, c := range cases {
		root := filepath.Join(t.TempDir(), filepath.FromSlash(c.root))
		for name, body := range c.files {
			p := filepath.Join(root, filepath.FromSlash(name))
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		findings, _, err := Scan(root, nil)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, f := range findings {
			for _, a := range f.CryptographicAssets {
				got = append(got, f.FilePath+" "+a.Rules[0].ID)
			}
		}
		sort.Strings(got)
		if g := strings.Join(got, ","); g != c.want {
			t.Errorf("scan of %s/: got %q, want %q", c.root, g, c.want)
		}
	}
}

// A scan of a parent folder reads each file in the format a narrower scan
// gives it: product file names and content decide before the folder.
func TestParentScanReadsWhatNarrowerScansRead(t *testing.T) {
	files := map[string]string{
		"nginx/misc/ssl.conf":                 "SSLProtocol -all +TLSv1.2\n",
		"nginx/misc/pg-test.conf":             "ssl_min_protocol_version = 'TLSv1.2'\n",
		"nginx/db/postgresql.conf":            "ssl_min_protocol_version = 'TLSv1.3'\n",
		"nginx/conf.d/plain.conf":             "server { listen 443 ssl; }\nssl_protocols TLSv1.2;\n",
		"nginx/sites-available/site":          "server { ssl_protocols TLSv1.3; }\n",
		"apache2/mods-enabled/ssl.conf":       "<ifmodule mod_ssl.c>\n  sslprotocol -all +TLSv1.3\n</ifmodule>\n",
		"apache/kafka/docker/nginx.conf":      "server { ssl_protocols TLSv1.2 TLSv1.3; }\n",
		"apache/kafka/docker/postgresql.conf": "ssl_min_protocol_version = 'TLSv1.2'\n",
	}
	want := map[string]string{
		"nginx/misc/ssl.conf":                 "config.apache.sslprotocol.protocol",
		"nginx/misc/pg-test.conf":             "config.postgresql.ssl-min-protocol-version.protocol",
		"nginx/db/postgresql.conf":            "config.postgresql.ssl-min-protocol-version.protocol",
		"nginx/conf.d/plain.conf":             "config.nginx.ssl-protocols.protocol",
		"nginx/sites-available/site":          "config.nginx.ssl-protocols.protocol",
		"apache2/mods-enabled/ssl.conf":       "config.apache.sslprotocol.protocol",
		"apache/kafka/docker/nginx.conf":      "config.nginx.ssl-protocols.protocol",
		"apache/kafka/docker/postgresql.conf": "config.postgresql.ssl-min-protocol-version.protocol",
	}
	got := scanAssets(t, files)
	for file, rule := range want {
		if len(got[file]) == 0 || got[file][0].Rules[0].ID != rule {
			t.Errorf("%s: got %+v, want %s", file, got[file], rule)
		}
	}
	if len(got) != len(want) {
		t.Errorf("%d files reported, want %d", len(got), len(want))
	}
}

// A content check matching only in a comment does not decide the format.
func TestSniffIgnoresComments(t *testing.T) {
	migrated := "# migrated from Apache: was SSLProtocol all -SSLv3 and SSLCipherSuite HIGH\nserver { ssl_protocols TLSv1.2; }\n"
	// Commented out, the PostgreSQL setting still decides: nginx cannot parse the file.
	pg := "# Minimum TLS version\n#ssl_min_protocol_version = 'TLSv1.2'\nssl = on\nssl_ciphers = 'ECDHE-RSA-AES128-GCM-SHA256'\n"
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "pg.conf"), []byte(pg), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, warnings, err := Scan(dir, nil); err != nil || len(warnings) != 0 {
		t.Errorf("pg.conf: warnings %+v, err %v", warnings, err)
	}
	got := scanAssets(t, map[string]string{
		"etc/nginx/conf.d/n10-migrated.conf": migrated,
		"etc/nginx/conf.d/a[1]*.conf":        migrated,
		"deploy/site.conf":                   "  # was ssl_min_protocol_version = 'TLSv1'\nserver { ssl_protocols TLSv1.3; }\n",
		"deploy/apache.conf":                 "# nginx used ssl_protocols\nSSLProtocol -all +TLSv1.2\n",
	})
	want := map[string]string{
		"etc/nginx/conf.d/n10-migrated.conf": "config.nginx.ssl-protocols.protocol",
		"etc/nginx/conf.d/a[1]*.conf":        "config.nginx.ssl-protocols.protocol",
		"deploy/site.conf":                   "config.nginx.ssl-protocols.protocol",
		"deploy/apache.conf":                 "config.apache.sslprotocol.protocol",
	}
	for file, rule := range want {
		if len(got[file]) != 1 || got[file][0].Rules[0].ID != rule {
			t.Errorf("%s: got %+v, want %s", file, got[file], rule)
		}
	}
}
