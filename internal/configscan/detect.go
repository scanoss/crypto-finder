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
	"slices"
	"strings"

	pqcdataset "github.com/scanoss/crypto-pqc-dataset"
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
		return detectObject(group)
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
	case "openssl-cnf groups", "openssl-cnf curves", "postgresql-conf ssl_groups", "postgresql-conf ssl_ecdh_curve",
		"nginx ssl_ecdh_curve":
		return groups(product, key, colonList(v))
	case "openssl-cnf cipherstring", "openssl-cnf ciphersuites", "postgresql-conf ssl_ciphers",
		"postgresql-conf ssl_tls13_ciphers", "nginx ssl_ciphers":
		return suites(product, key, cipherList(v))
	case "apache sslciphersuite":
		// A leading SSL or TLSv1.3 names the protocol the list is for.
		if f := strings.Fields(v); len(f) > 1 && (strings.EqualFold(f[0], "SSL") || strings.EqualFold(f[0], "TLSv1.3")) {
			return suites(product, key, cipherList(strings.Trim(strings.Join(f[1:], " "), `"'`)))
		}
		return suites(product, key, cipherList(v))
	case "openssl-cnf signaturealgorithms":
		return signatures(product, key, colonList(v))
	case "nginx ssl_conf_command", "apache sslopensslconfcmd":
		return confCommand(product, key, v)
	}
	return nil
}

// cipherList splits an OpenSSL cipher list, which accepts colons, semicolons, commas and spaces.
func cipherList(v string) []string {
	return strings.FieldsFunc(v, func(r rune) bool { return r == ':' || r == ';' || r == ',' || r == ' ' || r == '\t' })
}

// colonList splits an OpenSSL-style colon-separated list.
func colonList(v string) []string {
	var out []string
	for _, s := range strings.Split(v, ":") {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// name is an algorithm, group or suite name as libraries spell them.
var name = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.-]*$`)

// groups reports the groups a list enables, reading OpenSSL 3.5's ?, * and /;
// a removed (-) group, a keyword (DEFAULT) or nginx's auto names nothing.
func groups(product, key string, list []string) []declared {
	enabled := enabledGroups(list)
	hybrid := false
	for _, n := range enabled {
		if f, ok := pqcdataset.ResolveTLSGroup(n); ok && f.PQCStatus == pqcdataset.Hybrid {
			hybrid = true
		}
	}
	out := make([]declared, 0, len(enabled))
	for _, n := range enabled {
		md := map[string]string{"assetType": "algorithm", "algorithmPrimitive": "key-agree", "algorithmName": n}
		f, ok := pqcdataset.ResolveTLSGroup(n)
		if ok && !strings.EqualFold(f.Name, n) {
			// A group names a curve; its family says the curve exchanges keys.
			md["algorithmFamily"] = f.Name
		}
		// A group the dataset knows as classical, beside an enabled hybrid, is the
		// fallback for peers without post-quantum support; an unknown one is not marked.
		if hybrid && ok && f.PQCStatus != pqcdataset.Hybrid && f.PQCStatus != pqcdataset.Safe {
			md["hybridOffered"] = "true"
		}
		out = append(out, declared{
			rule: rule(product, key, whatGroup), message: "TLS key exchange group declared in configuration",
			metadata: md,
		})
	}
	return out
}

func enabledGroups(list []string) []string {
	var enabled []string
	for _, item := range list {
		for _, n := range strings.Split(item, "/") {
			n = strings.TrimLeft(strings.TrimSpace(n), "?*")
			if !name.MatchString(n) || strings.EqualFold(n, "auto") || strings.ToUpper(n) == n && !strings.ContainsAny(n, "0123456789") {
				continue
			}
			enabled = append(enabled, n)
		}
	}
	return enabled
}

// sigHash is OpenSSL's sig+hash spelling of a signature scheme (ECDSA+SHA256).
var sigHash = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.-]*\+[A-Za-z][A-Za-z0-9_.-]*$`)

func signatures(product, key string, names []string) []declared {
	var out []declared
	for _, n := range names {
		n = strings.TrimPrefix(n, "?") // OpenSSL 3.5: skipped when unknown
		if !name.MatchString(n) && !sigHash.MatchString(n) {
			continue
		}
		out = append(out, declared{
			rule: rule(product, key, whatSignature), message: "TLS signature algorithm declared in configuration",
			metadata: map[string]string{"assetType": "algorithm", "algorithmPrimitive": "signature", "algorithmName": n},
		})
	}
	return out
}

// suites reports cipher suite names; OpenSSL keywords, selectors, exclusions
// (HIGH, kDHEPSK, !aNULL, @SECLEVEL=2) and protocol names are not suites.
func suites(product, key string, names []string) []declared {
	var out []declared
	for _, n := range names {
		_, isProtocol := protocolVersions[strings.ToLower(n)]
		// A fragment (ECDHE-RSA) is no suite: it names part of what many select.
		if !name.MatchString(n) || isProtocol || isSelector(n) || !pqcdataset.IsTLSSuite(n) {
			continue
		}
		out = append(out, declared{
			rule: rule(product, key, whatCipherSuite), message: "TLS cipher suite declared in configuration",
			metadata: map[string]string{"assetType": "protocol", "protocolType": "tls", "protocolCipherSuites": n, "algorithmName": n},
		})
	}
	return out
}

// isSelector tells an OpenSSL selector (kDHEPSK, aRSA, eNULL) from a suite.
func isSelector(n string) bool {
	return len(n) > 1 && n[0] >= 'a' && n[0] <= 'z' && n[1] >= 'A' && n[1] <= 'Z'
}

// confCommand reads `Groups X:Y` or `Curves X:Y` passed through to OpenSSL.
func confCommand(product, key, v string) []declared {
	f := strings.Fields(v)
	if len(f) < 2 {
		return nil
	}
	arg := strings.Trim(strings.Join(f[1:], " "), `"'`) // httpd documents a quoted argument
	switch strings.ToLower(strings.Trim(f[0], `"'`)) {
	case "groups", "curves":
		return groups(product, key, colonList(arg))
	case "minprotocol", "maxprotocol":
		return protocols(product, key, []string{arg})
	case "ciphersuites", "cipherstring":
		return suites(product, key, cipherList(arg))
	case "signaturealgorithms":
		return signatures(product, key, colonList(arg))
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
