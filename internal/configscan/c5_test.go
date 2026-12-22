// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package configscan

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"
)

// Only a classical group listed beside a hybrid is marked as its fallback.
func TestHybridOfferedMarksTheClassicalFallback(t *testing.T) {
	got := map[string]string{}
	for _, a := range scanAssets(t, map[string]string{
		"openssl.cnf": "[s]\nGroups = X25519MLKEM768:X25519:prime256v1\n",
		"nginx.conf":  "http { ssl_ecdh_curve secp384r1; }\n",
	}) {
		for _, x := range a {
			got[x.Metadata["algorithmName"]] = x.Metadata["hybridOffered"]
		}
	}
	want := map[string]string{"X25519MLKEM768": "", "X25519": "true", "prime256v1": "true", "secp384r1": ""}
	for name, w := range want {
		if got[name] != w {
			t.Errorf("%s: hybridOffered %q, want %q", name, got[name], w)
		}
	}
}

// A root CA reports the certificate and its key, not its own signature.
func TestRootCAHasNoSignatureFinding(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := func(cn string, ca bool) string {
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: cn},
			NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour), BasicConstraintsValid: true, IsCA: ca}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	}
	got := scanAssets(t, map[string]string{"root.pem": cert("Root CA", true), "leaf.pem": cert("svc", false)})
	rules := func(file string) string {
		var ids []string
		for _, a := range got[file] {
			ids = append(ids, a.Rules[0].ID)
		}
		return strings.Join(ids, " ")
	}
	if r := rules("root.pem"); strings.Contains(r, RuleX509Signature) || !strings.Contains(r, RuleX509PublicKey) {
		t.Errorf("root.pem: %s", r)
	}
	if r := rules("leaf.pem"); !strings.Contains(r, RuleX509Signature) {
		t.Errorf("leaf.pem: %s", r)
	}
}
