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
	"encoding/asn1"
	"encoding/hex"
	"math/big"
	"strconv"

	"github.com/scanoss/reach/configfile"
)

// detectObject reports a certificate (with its signature and public key) or a
// private key, naming the raw OIDs reach reads.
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
	case configfile.SectionCertificate:
		if get("error") != "" {
			return nil
		}
		fp := get("fingerprintSHA256")
		sigName, pubName := oidName(get("signatureAlgorithmOID")), oidName(get("publicKeyAlgorithmOID"))
		size, curve := keyParameters(get("publicKeyAlgorithmOID"), get("publicKeyParametersOID"), get("subjectPublicKeyInfo"))
		pub := map[string]string{"assetType": "related-crypto-material", "materialType": "public-key", "materialAlgorithm": pubName,
			"algorithmName": pubName, "publicKeyFingerprintSHA256": get("publicKeyFingerprintSHA256")}
		setParameters(pub, size, curve)
		sig := map[string]string{"assetType": "algorithm", "algorithmPrimitive": "signature", "algorithmName": sigName, "oid": get("signatureAlgorithmOID")}
		cert := map[string]string{
			"assetType": "certificate", "certificateFormat": "X.509", "certificateType": "x509",
			"certificateSerialNumber": get("serialNumber"), "subject": get("subject"), "issuer": get("issuer"),
			"notValidBefore": get("notBefore"), "notValidAfter": get("notAfter"), "fingerprintSHA256": fp,
			"signatureAlgorithmName": sigName}
		if ca := get("basicConstraintsCA"); ca != "" {
			cert["basicConstraintsCA"] = ca
		}
		out := []declared{{rule: RuleX509Certificate, message: "X.509 certificate", identity: fp, metadata: cert}}
		// A root is trusted as it is, not through its own signature: nothing
		// to migrate there.
		if !(get("basicConstraintsCA") == "true" && get("subject") == get("issuer")) {
			out = append(out, declared{rule: RuleX509Signature, message: "Certificate signature algorithm", identity: fp,
				entry: named(group[0], "signatureAlgorithm", sigName), metadata: sig})
		}
		return append(out, declared{rule: RuleX509PublicKey, message: "Certificate public key", identity: fp,
			entry: named(group[0], "publicKeyAlgorithm", pubName), metadata: pub})
	case configfile.SectionPrivateKey:
		algOID := get("algorithmOID")
		alg := oidName(algOID)
		if algOID == "" {
			alg = pemKeyAlgorithms[get("pemType")]
			algOID = pemKeyOIDs[alg]
		}
		md := map[string]string{"assetType": "related-crypto-material", "materialType": "private-key", "materialAlgorithm": alg,
			"algorithmName": alg, "publicKeyFingerprintSHA256": get("publicKeyFingerprintSHA256")}
		size, curve := keyParameters(algOID, get("parametersOID"), get("subjectPublicKeyInfo"))
		setParameters(md, size, curve)
		if get("encrypted") == "true" {
			md["encrypted"] = "true"
			md["encryptionAlgorithm"] = firstOf(oidName(get("encryptionCipherOID")), oidName(get("encryptionSchemeOID")), get("dekInfoCipher"))
		}
		return []declared{{rule: RulePrivateKey, message: "Private key", identity: get("publicKeyFingerprintSHA256"),
			entry: privateKeyEntry(group[0], alg, get("error"), get("encrypted"), get("pemType")), metadata: md}}
	}
	return nil
}

// pemKeyOIDs are the key algorithm OIDs a legacy PEM type's algorithm stands for.
var pemKeyOIDs = map[string]string{"RSA": oidRSA, "ECDSA": oidECPublicKey}

// named is the entry an asset is reported at, under the attribute name and
// value it had when reach named algorithms, so its path and key stay stable.
func named(at configfile.Entry, key, value string) *configfile.Entry {
	at.Path, at.Value = []string{at.Path[0], key}, value
	return &at
}

func privateKeyEntry(at configfile.Entry, alg, errMsg, encrypted, pemType string) *configfile.Entry {
	switch {
	case alg != "":
		return named(at, "algorithm", alg)
	case errMsg != "":
		return named(at, "error", errMsg)
	case encrypted == "true":
		return named(at, "encrypted", "true")
	case pemType == "OPENSSH PRIVATE KEY":
		return named(at, "format", "openssh")
	}
	return &at
}

// keyParameters returns an RSA key's modulus size or an EC key's curve name.
func keyParameters(algOID, paramsOID, spkiHex string) (size, curve string) {
	switch algOID {
	case oidRSA:
		return rsaModulusBits(spkiHex), ""
	case oidECPublicKey:
		return "", oidName(paramsOID)
	}
	return "", ""
}

// rsaModulusBits reads the modulus from the SubjectPublicKeyInfo's ASN.1,
// not through x509, so a key x509 rejects still gets its size.
func rsaModulusBits(spkiHex string) string {
	der, err := hex.DecodeString(spkiHex)
	if err != nil || len(der) == 0 {
		return ""
	}
	var spki struct {
		Algorithm asn1.RawValue
		PublicKey asn1.BitString
	}
	if _, err := asn1.Unmarshal(der, &spki); err != nil {
		return ""
	}
	var pub struct {
		N *big.Int
		E int
	}
	if _, err := asn1.Unmarshal(spki.PublicKey.Bytes, &pub); err != nil || pub.N == nil {
		return ""
	}
	return strconv.Itoa(pub.N.BitLen())
}

func setParameters(md map[string]string, size, curve string) {
	if size != "" {
		md["materialSize"] = size
	}
	if curve != "" {
		md["materialCurve"] = curve
	}
}

func firstOf(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

// isSelector tells an OpenSSL selector (kDHEPSK, aRSA, eNULL) from a suite.
func isSelector(n string) bool {
	return len(n) > 1 && n[0] >= 'a' && n[0] <= 'z' && n[1] >= 'A' && n[1] <= 'Z'
}
