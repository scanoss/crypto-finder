// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package configscan

import (
	"strings"

	"github.com/scanoss/reach/configfile"
)

// detect returns the assets one setting, certificate or key declares.
func detect(group []configfile.Entry) []declared {
	e := group[0]
	if e.Block != "" {
		return detectObject(group)
	}
	key := strings.ToLower(e.Path[len(e.Path)-1])
	v := e.Value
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
		case "ssl_ciphers":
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
	case configfile.FormatProperties:
		switch key {
		case "jdk.tls.disabledalgorithms", "jdk.certpath.disabledalgorithms":
			return disabled("java", key, split(v, ","))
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

func rule(product, key, what string) string {
	return "config." + product + "." + strings.ReplaceAll(strings.ToLower(key), "_", "-") + "." + what
}

func groups(product, key string, names []string) []declared {
	var out []declared
	for _, n := range names {
		out = append(out, declared{rule: rule(product, key, "group"), message: "TLS key exchange group declared in configuration",
			metadata: map[string]string{"assetType": "algorithm", "algorithmPrimitive": "key-agree", "algorithmName": n}})
	}
	return out
}

func signatures(product, key string, names []string) []declared {
	var out []declared
	for _, n := range names {
		out = append(out, declared{rule: rule(product, key, "signature"), message: "TLS signature algorithm declared in configuration",
			metadata: map[string]string{"assetType": "algorithm", "algorithmPrimitive": "signature", "algorithmName": n}})
	}
	return out
}

// protocols reports TLS versions; "TLSv1.2" becomes version "1.2".
func protocols(product, key string, versions []string) []declared {
	var out []declared
	for _, v := range versions {
		version := strings.TrimPrefix(strings.TrimPrefix(v, "TLSv"), "TLS")
		ptype := "tls"
		if strings.HasPrefix(v, "SSLv") {
			ptype, version = "ssl", strings.TrimPrefix(v, "SSLv")
		}
		out = append(out, declared{rule: rule(product, key, "protocol"), message: "TLS protocol version declared in configuration",
			metadata: map[string]string{"assetType": "protocol", "protocolType": ptype, "protocolVersion": version, "algorithmName": v}})
	}
	return out
}

// suites reports cipher suite names; OpenSSL keywords and exclusions
// (HIGH, !aNULL, @SECLEVEL=2) are not suites and are left out.
func suites(product, key string, names []string) []declared {
	var out []declared
	for _, n := range names {
		if strings.ContainsAny(n[:1], "!-+@") || strings.ToUpper(n) == n && !strings.Contains(n, "_") && !strings.Contains(n, "-") {
			continue
		}
		out = append(out, declared{rule: rule(product, key, "cipher-suite"), message: "TLS cipher suite declared in configuration",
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

// apacheProtocols keeps the versions SSLProtocol enables: `all -SSLv3
// +TLSv1.2` adds and removes from the previous value; "all" stays as is.
func apacheProtocols(v string) []string {
	var on []string
	for _, t := range strings.Fields(v) {
		switch {
		case strings.HasPrefix(t, "-"):
			name := t[1:]
			kept := on[:0]
			for _, o := range on {
				if !strings.EqualFold(o, name) {
					kept = append(kept, o)
				}
			}
			on = kept
		default:
			on = append(on, strings.TrimPrefix(t, "+"))
		}
	}
	return on
}

// disabled reports what java.security forbids: not crypto in use, so the
// asset says so in disabledBy. Constraints such as "RSA keySize < 1024" keep
// their algorithm name only.
func disabled(product, key string, items []string) []declared {
	var out []declared
	for _, it := range items {
		name := strings.Fields(it)[0]
		if strings.HasPrefix(name, "include") {
			continue
		}
		out = append(out, declared{rule: rule(product, key, "disabled"), message: "Algorithm disabled by configuration",
			metadata: map[string]string{"assetType": "algorithm", "algorithmName": name, "configuredAs": "disabled", "constraint": it}})
	}
	return out
}

// detectObject reports a certificate (with its signature and public key) or a
// private key.
func detectObject(group []configfile.Entry) []declared {
	attr := map[string]*configfile.Entry{}
	for i := range group {
		attr[group[i].Path[1]] = &group[i]
	}
	get := func(k string) string {
		if e := attr[k]; e != nil {
			return e.Value
		}
		return ""
	}
	switch group[0].Path[0] {
	case "certificate":
		if get("error") != "" {
			return nil
		}
		fp := get("fingerprintSHA256")
		pub := map[string]string{"assetType": "related-crypto-material", "materialType": "public-key", "materialAlgorithm": get("publicKeyAlgorithm"), "algorithmName": get("publicKeyAlgorithm")}
		if p := get("publicKeyParameters"); p != "" {
			if isDigits(p) {
				pub["materialSize"] = p
			} else {
				pub["materialCurve"] = p
			}
		}
		return []declared{
			{rule: "config.x509.certificate", message: "X.509 certificate", identity: fp, metadata: map[string]string{
				"assetType": "certificate", "certificateFormat": "X.509", "certificateType": "x509",
				"certificateSerialNumber": get("serialNumber"), "subject": get("subject"), "issuer": get("issuer"),
				"notValidBefore": get("notBefore"), "notValidAfter": get("notAfter"), "fingerprintSHA256": fp,
				"signatureAlgorithmName": get("signatureAlgorithm")}},
			{rule: "config.x509.signature", message: "Certificate signature algorithm", identity: fp, entry: attr["signatureAlgorithm"], metadata: map[string]string{
				"assetType": "algorithm", "algorithmPrimitive": "signature", "algorithmName": get("signatureAlgorithm"), "oid": get("signatureAlgorithmOID")}},
			{rule: "config.x509.public-key", message: "Certificate public key", identity: fp, entry: attr["publicKeyAlgorithm"], metadata: pub},
		}
	case "privateKey":
		md := map[string]string{"assetType": "related-crypto-material", "materialType": "private-key", "materialAlgorithm": get("algorithm"), "algorithmName": get("algorithm")}
		if p := get("parameters"); p != "" {
			if isDigits(p) {
				md["materialSize"] = p
			} else {
				md["materialCurve"] = p
			}
		}
		if get("encrypted") == "true" {
			md["encrypted"] = "true"
			md["encryptionAlgorithm"] = get("encryptionAlgorithm")
		}
		return []declared{{rule: "config.key.private-key", message: "Private key", identity: get("publicKeyFingerprintSHA256"), metadata: md}}
	}
	return nil
}

func isDigits(s string) bool {
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return s != ""
}
