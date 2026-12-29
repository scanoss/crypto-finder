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
	"slices"
	"strings"

	"github.com/scanoss/reach/configfile"
)

// products name each format in rule ids.
var products = map[string]string{
	configfile.FormatOpenSSL: "openssl", configfile.FormatPostgreSQL: "postgresql",
	configfile.FormatNginx: "nginx", configfile.FormatApache: "apache",
}

// detect returns the assets one setting, certificate or key declares.
func detect(group []configfile.Entry) []declared {
	e := group[0]
	if e.Block != "" {
		return nil
	}
	key := strings.ToLower(e.Path[len(e.Path)-1])
	v := strings.Trim(strings.TrimSpace(e.Value), `"'`)
	if strings.Contains(v, "$") { // a variable: the value is decided elsewhere
		return nil
	}
	product := products[e.Format]
	switch e.Format + " " + key {
	case "openssl-cnf minprotocol", "openssl-cnf maxprotocol",
		"postgresql-conf ssl_min_protocol_version", "postgresql-conf ssl_max_protocol_version":
		return protocols(product, key, []string{v})
	case "nginx ssl_protocols":
		return protocols(product, key, strings.Fields(v))
	case "apache sslprotocol":
		return protocols(product, key, apacheProtocols(v))
	}
	return nil
}

// protocolVersions are the version names libraries accept, lower-cased, with
// the protocol and version they mean; anything else (all, None, "") names none.
var protocolVersions = map[string][2]string{
	"sslv2": {"ssl", "2"}, "sslv3": {"ssl", "3"},
	"tlsv1": {"tls", "1.0"}, "tlsv1.0": {"tls", "1.0"}, "tlsv1.1": {"tls", "1.1"}, "tlsv1.2": {"tls", "1.2"}, "tlsv1.3": {"tls", "1.3"},
	"dtlsv1": {"dtls", "1.0"}, "dtlsv1.0": {"dtls", "1.0"}, "dtlsv1.2": {"dtls", "1.2"},
}

// protocols reports TLS versions; "TLSv1.2" becomes version "1.2".
func protocols(product, key string, versions []string) []declared {
	var out []declared
	for _, v := range versions {
		pv, ok := protocolVersions[strings.ToLower(strings.TrimSpace(v))]
		if !ok {
			continue
		}
		out = append(out, declared{
			rule: rule(product, key, whatProtocol), message: "TLS protocol version declared in configuration",
			metadata: map[string]string{"assetType": "protocol", "protocolType": pv[0], "protocolVersion": pv[1], "algorithmName": v},
		})
	}
	return out
}

// apacheAll is what SSLProtocol's "all" enables on every build with OpenSSL
// 1.0.1 or later; SSLv3 and TLSv1.3 depend on the build, so "all" claims neither.
var apacheAll = []string{"TLSv1", "TLSv1.1", "TLSv1.2"}

// apacheVersions are the versions SSLProtocol accepts.
var apacheVersions = []string{"SSLv3", "TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"}

// apacheProtocols reads SSLProtocol as httpd does: "+" adds, "-" removes, a bare
// word replaces the set, and a word httpd refuses leaves the value unknown.
func apacheProtocols(v string) []string {
	var on []string
	for _, t := range strings.Fields(v) {
		op := t[0]
		if op == '+' || op == '-' {
			t = t[1:]
		}
		var set []string
		switch i := slices.IndexFunc(apacheVersions, func(s string) bool { return strings.EqualFold(s, t) }); {
		case strings.EqualFold(t, "all"):
			set = apacheAll
		case i >= 0:
			set = apacheVersions[i : i+1]
		case op == '-' && strings.EqualFold(t, "SSLv2"): // httpd ignores it
			continue
		default:
			return nil
		}
		switch op {
		case '-':
			on = slices.DeleteFunc(on, func(o string) bool { return slices.Contains(set, o) })
		case '+':
			for _, s := range set {
				if !slices.Contains(on, s) {
					on = append(on, s)
				}
			}
		default:
			on = slices.Clone(set)
		}
	}
	return on
}
