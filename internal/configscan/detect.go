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
	switch e.Format {
	case configfile.FormatOpenSSL:
		switch key {
		case "groups", "curves":
			return groups("openssl", key, split(v, ":"))
		case "minprotocol", "maxprotocol":
			return protocols("openssl", key, []string{v})
		case "cipherstring", "ciphersuites":
			return suites("openssl", key, split(v, ":"))
		case "signaturealgorithms":
			return signatures("openssl", key, split(v, ":"))
		}
	case configfile.FormatPostgreSQL:
		switch key {
		case "ssl_groups", "ssl_ecdh_curve":
			return groups("postgresql", key, split(v, ":"))
		case "ssl_min_protocol_version", "ssl_max_protocol_version":
			return protocols("postgresql", key, []string{v})
		case "ssl_ciphers", "ssl_tls13_ciphers":
			return suites("postgresql", key, split(v, ":"))
		}
	case configfile.FormatNginx:
		switch key {
		case "ssl_protocols":
			return protocols("nginx", key, strings.Fields(v))
		case "ssl_ciphers":
			return suites("nginx", key, split(v, ":"))
		case "ssl_ecdh_curve":
			return groups("nginx", key, split(v, ":"))
		case "ssl_conf_command":
			return confCommand("nginx", key, v)
		}
	case configfile.FormatApache:
		switch key {
		case "sslprotocol":
			return protocols("apache", key, apacheProtocols(v))
		case "sslciphersuite":
			f := strings.Fields(v)
			if len(f) == 2 { // SSLCipherSuite TLSv1.3 TLS_AES_...
				return suites("apache", key, split(f[1], ":"))
			}
			return suites("apache", key, split(v, ":"))
		case "sslopensslconfcmd":
			return confCommand("apache", key, v)
		}
	}
	return nil
}

func split(v, sep string) []string {
	var out []string
	for _, s := range strings.Split(v, sep) {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// name is an algorithm, group or suite name as libraries spell them.
var name = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.-]*$`)

// groups reports the groups a list enables. OpenSSL 3.5 marks a group
// optional (?) or key-share (*) and tuples them with /; a removed (-) group,
// a keyword (DEFAULT) or nginx's auto names nothing in use.
func groups(product, key string, list []string) []declared {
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
	hybrid := false
	for _, n := range enabled {
		if f, ok := pqcdataset.ResolveTLSGroup(n); ok && f.PQCStatus == pqcdataset.Hybrid {
			hybrid = true
		}
	}
	var out []declared
	for _, n := range enabled {
		md := map[string]string{"assetType": "algorithm", "algorithmPrimitive": "key-agree", "algorithmName": n}
		f, ok := pqcdataset.ResolveTLSGroup(n)
		if ok && !strings.EqualFold(f.Name, n) {
			// A group names a curve; its family says the curve exchanges keys.
			md["algorithmFamily"] = f.Name
		}
		// A classical group listed beside an enabled hybrid is the fallback
		// for peers without post-quantum support.
		if hybrid && (!ok || f.PQCStatus != pqcdataset.Hybrid) {
			md["hybridOffered"] = "true"
		}
		out = append(out, declared{rule: rule(product, key, whatGroup), message: "TLS key exchange group declared in configuration",
			metadata: md})
	}
	return out
}

func signatures(product, key string, names []string) []declared {
	var out []declared
	for _, n := range names {
		if !name.MatchString(n) {
			continue
		}
		out = append(out, declared{rule: rule(product, key, whatSignature), message: "TLS signature algorithm declared in configuration",
			metadata: map[string]string{"assetType": "algorithm", "algorithmPrimitive": "signature", "algorithmName": n}})
	}
	return out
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
		out = append(out, declared{rule: rule(product, key, whatProtocol), message: "TLS protocol version declared in configuration",
			metadata: map[string]string{"assetType": "protocol", "protocolType": pv[0], "protocolVersion": pv[1], "algorithmName": v}})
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
		out = append(out, declared{rule: rule(product, key, whatCipherSuite), message: "TLS cipher suite declared in configuration",
			metadata: map[string]string{"assetType": "protocol", "protocolType": "tls", "protocolCipherSuites": n, "algorithmName": n}})
	}
	return out
}

// confCommand reads `Groups X:Y` or `Curves X:Y` passed through to OpenSSL.
func confCommand(product, key, v string) []declared {
	f := strings.Fields(v)
	if len(f) != 2 {
		return nil
	}
	switch strings.ToLower(f[0]) {
	case "groups", "curves":
		return groups(product, key, split(f[1], ":"))
	case "minprotocol", "maxprotocol":
		return protocols(product, key, []string{f[1]})
	case "ciphersuites", "cipherstring":
		return suites(product, key, split(f[1], ":"))
	case "signaturealgorithms":
		return signatures(product, key, split(f[1], ":"))
	}
	return nil
}

// apacheAll is what SSLProtocol's "all" enables on every build with OpenSSL
// 1.0.1 or later; SSLv3 and TLSv1.3 depend on the build, so "all" claims neither.
var apacheAll = []string{"TLSv1", "TLSv1.1", "TLSv1.2"}

// apacheVersions are the versions SSLProtocol accepts.
var apacheVersions = []string{"SSLv3", "TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"}

// apacheProtocols returns the versions SSLProtocol enables, as httpd reads it:
// "+" adds, "-" removes, and a word without either replaces the set. A word
// httpd would refuse leaves the value unknown.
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
