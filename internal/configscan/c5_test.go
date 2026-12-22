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

// A group names a curve; its family tells the dataset it exchanges keys.
func TestGroupsCarryTheirFamily(t *testing.T) {
	got := map[string]string{}
	for _, a := range scanAssets(t, map[string]string{
		"openssl.cnf": "[s]\nGroups = X25519MLKEM768:X25519:ffdhe2048:brainpoolP999\n",
	}) {
		for _, x := range a {
			got[x.Metadata["algorithmName"]] = x.Metadata["algorithmFamily"]
		}
	}
	want := map[string]string{"X25519MLKEM768": "", "X25519": "ECDH", "ffdhe2048": "DH", "brainpoolP999": ""}
	for name, w := range want {
		if got[name] != w {
			t.Errorf("%s: algorithmFamily %q, want %q", name, got[name], w)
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

// A removed (-) hybrid enables nothing, so the classical groups are not its fallback.
func TestRemovedHybridMarksNoFallback(t *testing.T) {
	for _, a := range scanAssets(t, map[string]string{"openssl.cnf": "[s]\nGroups = X25519:secp256r1:-X25519MLKEM768\n"})["openssl.cnf"] {
		if a.Metadata["hybridOffered"] != "" {
			t.Errorf("%s: hybridOffered", a.Metadata["algorithmName"])
		}
	}
}

// A suite fragment such as ECDHE-RSA names no suite.
func TestSuiteFragmentsAreNotSuites(t *testing.T) {
	got := declaredIn(t, map[string]string{"nginx.conf": "http { ssl_ciphers ECDHE-RSA:RSA-SHA256:ECDHE-RSA-AES128-GCM-SHA256; }\n"}, "nginx.conf")
	if got != "config.nginx.ssl-ciphers.cipher-suite ECDHE-RSA-AES128-GCM-SHA256" {
		t.Errorf("got\n%s", got)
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

// A long line gives a bounded match, and a file declaring too much is skipped.
func TestReportSizeIsBounded(t *testing.T) {
	suites := strings.Repeat("ECDHE-RSA-AES128-GCM-SHA256:", 2000)
	got := scanAssets(t, map[string]string{"nginx.conf": "http { ssl_ciphers " + suites + "; }\n"})["nginx.conf"]
	if len(got) != 2000 {
		t.Fatalf("%d assets, want 2000", len(got))
	}
	for _, a := range got {
		if len(a.Match) > maxMatch {
			t.Fatalf("match of %d bytes", len(a.Match))
		}
	}
	many := strings.Repeat("ssl_protocols TLSv1.2 TLSv1.3;\n", maxAssetsPerFile/2+1)
	if got := scanAssets(t, map[string]string{"nginx.conf": "http {\n" + many + "}\n"})["nginx.conf"]; len(got) != 0 {
		t.Errorf("%d assets from an oversized file, want none", len(got))
	}
}
