// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package configscan

import "github.com/scanoss/reach/configfile"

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
		pub := map[string]string{"assetType": "related-crypto-material", "materialType": "public-key", "materialAlgorithm": get("publicKeyAlgorithm"),
			"algorithmName": get("publicKeyAlgorithm"), "publicKeyFingerprintSHA256": get("publicKeyFingerprintSHA256")}
		if p := get("publicKeyParameters"); p != "" {
			if isDigits(p) {
				pub["materialSize"] = p
			} else {
				pub["materialCurve"] = p
			}
		}
		return []declared{
			{rule: RuleX509Certificate, message: "X.509 certificate", identity: fp, metadata: map[string]string{
				"assetType": "certificate", "certificateFormat": "X.509", "certificateType": "x509",
				"certificateSerialNumber": get("serialNumber"), "subject": get("subject"), "issuer": get("issuer"),
				"notValidBefore": get("notBefore"), "notValidAfter": get("notAfter"), "fingerprintSHA256": fp,
				"signatureAlgorithmName": get("signatureAlgorithm")}},
			{rule: RuleX509Signature, message: "Certificate signature algorithm", identity: fp, entry: attr["signatureAlgorithm"], metadata: signatureMetadata(get)},
			{rule: RuleX509PublicKey, message: "Certificate public key", identity: fp, entry: attr["publicKeyAlgorithm"], metadata: pub},
		}
	case "privateKey":
		md := map[string]string{"assetType": "related-crypto-material", "materialType": "private-key", "materialAlgorithm": get("algorithm"),
			"algorithmName": get("algorithm"), "publicKeyFingerprintSHA256": get("publicKeyFingerprintSHA256")}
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
		return []declared{{rule: RulePrivateKey, message: "Private key", identity: get("publicKeyFingerprintSHA256"), metadata: md}}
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

// signatureMetadata names a certificate's signature; a self-signed one is
// made with the certificate's own key, whose size the dataset needs.
func signatureMetadata(get func(string) string) map[string]string {
	md := map[string]string{"assetType": "algorithm", "algorithmPrimitive": "signature", "algorithmName": get("signatureAlgorithm"), "oid": get("signatureAlgorithmOID")}
	if get("subject") == get("issuer") && isDigits(get("publicKeyParameters")) {
		md["keyLength"] = get("publicKeyParameters")
	}
	return md
}

// isSelector tells an OpenSSL selector (kDHEPSK, aRSA, eNULL) from a suite.
func isSelector(n string) bool {
	return len(n) > 1 && n[0] >= 'a' && n[0] <= 'z' && n[1] >= 'A' && n[1] <= 'Z'
}
