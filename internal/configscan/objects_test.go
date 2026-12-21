// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package configscan

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"github.com/scanoss/reach/configfile"
)

func objectAssets(t *testing.T, data []byte) map[string]map[string]string {
	t.Helper()
	entries, err := configfile.Parse(configfile.FormatPEM, "x.pem", data)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]map[string]string{}
	for _, g := range groupObjects(entries) {
		for _, d := range detectObject(g) {
			out[d.rule] = d.metadata
		}
	}
	return out
}

func certPEM(t *testing.T, signer any, pub any) []byte {
	t.Helper()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "same"},
		NotBefore: time.Unix(0, 0), NotAfter: time.Unix(1<<31, 0)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, signer)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestSignatureKeyLengthOnlyWhenItsOwnKeySigns(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	own := objectAssets(t, certPEM(t, key, &key.PublicKey))
	if own[RuleX509Signature]["algorithmName"] != "SHA256-RSA" || own[RuleX509Signature]["keyLength"] != "2048" || own[RuleX509PublicKey]["materialSize"] != "2048" {
		t.Errorf("self-signed: %v %v", own[RuleX509Signature], own[RuleX509PublicKey])
	}
	// Same subject and issuer, signed by another key: its size is not the signature's.
	issued := objectAssets(t, certPEM(t, other, &key.PublicKey))
	if l, ok := issued[RuleX509Signature]["keyLength"]; ok || issued[RuleX509PublicKey]["materialSize"] != "2048" {
		t.Errorf("self-issued: keyLength %q, public key %v", l, issued[RuleX509PublicKey])
	}
}

func TestLegacyEncryptedHeaderOnPKCS8GivesNoAlgorithm(t *testing.T) {
	data := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Headers: map[string]string{"Proc-Type": "4,ENCRYPTED", "DEK-Info": "AES-128-CBC,00112233445566778899aabbccddeeff"}, Bytes: []byte{1, 2, 3}})
	md := objectAssets(t, data)[RulePrivateKey]
	if md["algorithmName"] != "" || md["encrypted"] != "true" || md["encryptionAlgorithm"] != "AES-128-CBC" {
		t.Errorf("metadata %v", md)
	}
}
