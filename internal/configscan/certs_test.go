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

// A root CA reports the certificate and its key, not its own signature.
func TestRootCAHasNoSignatureFinding(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := func(cn string, ca bool) string {
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: cn},
			NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour), BasicConstraintsValid: true, IsCA: ca,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	}
	got := scanAssets(t, map[string]string{"root.pem": cert("Root CA", true), "leaf.pem": cert("svc", false)})
	rules := func(file string) string {
		ids := make([]string, 0, len(got[file]))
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

// The directory decides before the name, and a product in the name before a
// generic suffix; prose that quotes a certificate is no certificate.
func TestFileIsReadInTheRightFormat(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "svc"}, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	files := map[string]string{
		"etc/nginx/conf.d/postgres-proxy.conf": "server { ssl_protocols TLSv1.2; }\n",
		"deploy/nginx-default.conf":            "server { ssl_protocols TLSv1.2; }\n",
		"docs/README.md":                       "Example:\n" + cert,
		"docs/notes.txt":                       cert,
		"docs/guide.rst":                       cert,
	}
	for _, f := range []string{"etc/nginx/conf.d/postgres-proxy.conf", "deploy/nginx-default.conf"} {
		if got := declaredIn(t, files, f); got != "config.nginx.ssl-protocols.protocol TLSv1.2" {
			t.Errorf("%s: %q", f, got)
		}
	}
	all := scanAssets(t, files)
	for _, f := range []string{"docs/README.md", "docs/notes.txt", "docs/guide.rst"} {
		if len(all[f]) > 0 {
			t.Errorf("%s: %d assets", f, len(all[f]))
		}
	}
}
