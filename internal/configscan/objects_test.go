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

// The key size belongs to the public key: the signature never carries one.
func TestSignatureCarriesNoKeyLength(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	got := objectAssets(t, certPEM(t, key, &key.PublicKey))
	if l, ok := got[RuleX509Signature]["keyLength"]; ok || got[RuleX509Signature]["algorithmName"] != "SHA256-RSA" || got[RuleX509PublicKey]["materialSize"] != "2048" {
		t.Errorf("keyLength %q; %v %v", l, got[RuleX509Signature], got[RuleX509PublicKey])
	}
}

func TestLegacyEncryptedHeaderOnPKCS8GivesNoAlgorithm(t *testing.T) {
	data := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Headers: map[string]string{"Proc-Type": "4,ENCRYPTED", "DEK-Info": "AES-128-CBC,00112233445566778899aabbccddeeff"}, Bytes: []byte{1, 2, 3}})
	md := objectAssets(t, data)[RulePrivateKey]
	if md["algorithmName"] != "" || md["encrypted"] != "true" || md["encryptionAlgorithm"] != "AES-128-CBC" {
		t.Errorf("metadata %v", md)
	}
}
