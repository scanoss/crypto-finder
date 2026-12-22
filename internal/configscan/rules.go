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

import "strings"

// Rule ids are a stable contract: consumers key findings and their triage on
// them, so an id is never renamed. The config. prefix is reserved for them.
const (
	RuleX509Certificate = "config.x509.certificate"
	RuleX509Signature   = "config.x509.signature"
	RuleX509PublicKey   = "config.x509.public-key"
	RulePrivateKey      = "config.key.private-key"
)

// ruleKey is a setting (product and lower-case key) and what it declares.
type ruleKey struct{ product, key, what string }

// What a setting declares.
const (
	whatGroup       = "group"
	whatProtocol    = "protocol"
	whatCipherSuite = "cipher-suite"
	whatSignature   = "signature"
)

var settingRules = map[ruleKey]string{
	{"openssl", "groups", whatGroup}:                         "config.openssl.groups.group",
	{"openssl", "curves", whatGroup}:                         "config.openssl.curves.group",
	{"openssl", "minprotocol", whatProtocol}:                 "config.openssl.minprotocol.protocol",
	{"openssl", "maxprotocol", whatProtocol}:                 "config.openssl.maxprotocol.protocol",
	{"openssl", "cipherstring", whatCipherSuite}:             "config.openssl.cipherstring.cipher-suite",
	{"openssl", "ciphersuites", whatCipherSuite}:             "config.openssl.ciphersuites.cipher-suite",
	{"openssl", "signaturealgorithms", whatSignature}:        "config.openssl.signaturealgorithms.signature",
	{"postgresql", "ssl_groups", whatGroup}:                  "config.postgresql.ssl-groups.group",
	{"postgresql", "ssl_ecdh_curve", whatGroup}:              "config.postgresql.ssl-ecdh-curve.group",
	{"postgresql", "ssl_min_protocol_version", whatProtocol}: "config.postgresql.ssl-min-protocol-version.protocol",
	{"postgresql", "ssl_max_protocol_version", whatProtocol}: "config.postgresql.ssl-max-protocol-version.protocol",
	{"postgresql", "ssl_ciphers", whatCipherSuite}:           "config.postgresql.ssl-ciphers.cipher-suite",
	{"postgresql", "ssl_tls13_ciphers", whatCipherSuite}:     "config.postgresql.ssl-tls13-ciphers.cipher-suite",
	{"nginx", "ssl_protocols", whatProtocol}:                 "config.nginx.ssl-protocols.protocol",
	{"nginx", "ssl_ciphers", whatCipherSuite}:                "config.nginx.ssl-ciphers.cipher-suite",
	{"nginx", "ssl_ecdh_curve", whatGroup}:                   "config.nginx.ssl-ecdh-curve.group",
	{"nginx", "ssl_conf_command", whatGroup}:                 "config.nginx.ssl-conf-command.group",
	{"nginx", "ssl_conf_command", whatProtocol}:              "config.nginx.ssl-conf-command.protocol",
	{"nginx", "ssl_conf_command", whatCipherSuite}:           "config.nginx.ssl-conf-command.cipher-suite",
	{"nginx", "ssl_conf_command", whatSignature}:             "config.nginx.ssl-conf-command.signature",
	{"apache", "sslprotocol", whatProtocol}:                  "config.apache.sslprotocol.protocol",
	{"apache", "sslciphersuite", whatCipherSuite}:            "config.apache.sslciphersuite.cipher-suite",
	{"apache", "sslopensslconfcmd", whatGroup}:               "config.apache.sslopensslconfcmd.group",
	{"apache", "sslopensslconfcmd", whatProtocol}:            "config.apache.sslopensslconfcmd.protocol",
	{"apache", "sslopensslconfcmd", whatCipherSuite}:         "config.apache.sslopensslconfcmd.cipher-suite",
	{"apache", "sslopensslconfcmd", whatSignature}:           "config.apache.sslopensslconfcmd.signature",
}

// rule returns the id of what a setting declares; "" when the table has none,
// and the caller then reports nothing.
func rule(product, key, what string) string {
	return settingRules[ruleKey{product, strings.ToLower(key), what}]
}
