// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package configscan

import (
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
	"config.apache.default-groups",
	"config.apache.sslciphersuite.cipher-suite",
	"config.apache.sslopensslconfcmd.cipher-suite",
	"config.apache.sslopensslconfcmd.group",
	"config.apache.sslopensslconfcmd.protocol",
	"config.apache.sslopensslconfcmd.signature",
	"config.apache.sslprotocol.protocol",
	"config.key.private-key",
	"config.nginx.default-groups",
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
	"config.openssl.default-groups",
	"config.openssl.groups.group",
	"config.openssl.maxprotocol.protocol",
	"config.openssl.minprotocol.protocol",
	"config.openssl.signaturealgorithms.signature",
	"config.postgresql.default-groups",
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

func scanFiles(t *testing.T, files map[string]string) map[string][]string {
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
	out := map[string][]string{}
	for _, f := range findings {
		for _, a := range f.CryptographicAssets {
			out[f.FilePath] = append(out[f.FilePath], a.Rules[0].ID)
		}
	}
	return out
}

func TestDefaultGroupsWhenTLSSetsNoGroups(t *testing.T) {
	got := scanFiles(t, map[string]string{
		"nginx.conf":            "http { server { ssl_conf_command Ciphersuites TLS_CHACHA20_POLY1305_SHA256; } }\n",
		"grouped/nginx.conf":    "http { server { ssl_protocols TLSv1.3; ssl_ecdh_curve X25519MLKEM768:X25519; } }\n",
		"postgresql.conf":       "ssl_tls13_ciphers = 'TLS_AES_256_GCM_SHA384'\n",
		"openssl.cnf":           "[system_default_sect]\nSignatureAlgorithms = ed25519\n",
		"conf/apache2/ssl.conf": "SSLProtocol -all +TLSv1.3\nSSLOpenSSLConfCmd Groups X25519\n",
	})
	want := map[string][]string{
		"nginx.conf":            {"config.nginx.ssl-conf-command.cipher-suite", "config.nginx.default-groups"},
		"grouped/nginx.conf":    {"config.nginx.ssl-protocols.protocol", "config.nginx.ssl-ecdh-curve.group", "config.nginx.ssl-ecdh-curve.group"},
		"postgresql.conf":       {"config.postgresql.ssl-tls13-ciphers.cipher-suite", "config.postgresql.default-groups"},
		"openssl.cnf":           {"config.openssl.signaturealgorithms.signature"},
		"conf/apache2/ssl.conf": {"config.apache.sslprotocol.protocol", "config.apache.sslopensslconfcmd.group"},
	}
	for file, ids := range want {
		if strings.Join(got[file], " ") != strings.Join(ids, " ") {
			t.Errorf("%s: got %v, want %v", file, got[file], ids)
		}
	}
}
