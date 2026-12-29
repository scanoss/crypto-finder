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
	ids := make([]string, 0, len(settingRules)+4)
	ids = append(ids, RuleX509Certificate, RuleX509Signature, RuleX509PublicKey, RulePrivateKey)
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
