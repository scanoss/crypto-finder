// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: GPL-2.0-only

package pqc

import (
	"cmp"
	"maps"
	"reflect"
	"strings"
	"testing"

	"github.com/scanoss/crypto-finder/internal/entities"
	"github.com/scanoss/crypto-finder/internal/oid"
)

func TestAnnotate(t *testing.T) {
	asset := func(m map[string]string) entities.CryptographicAsset { return entities.CryptographicAsset{Metadata: m} }
	report := &entities.InterimReport{Findings: []entities.Finding{{CryptographicAssets: []entities.CryptographicAsset{
		asset(map[string]string{"algorithmFamily": "RSAES-OAEP"}),
		asset(map[string]string{"algorithmName": "RSA-PKCS1v15-SHA256"}),
		asset(map[string]string{"algorithmFamily": "SHA-2"}),
		asset(map[string]string{"algorithmFamily": "HPKE"}),
		asset(map[string]string{"api": "no algorithm identity"}),
	}}}}
	Annotate((*oid.ResolvedReport)(report))
	a := report.Findings[0].CryptographicAssets

	for _, i := range []int{0, 1} {
		c := a[i].PQC
		if c == nil || c.Status != "vulnerable" || c.Family != "RSA" || c.Deadline != 2028 || len(c.Deadlines) != 2 || c.DatasetVersion == "" {
			t.Fatalf("asset %d: %+v", i, c)
		}
		if cnsa := c.Deadlines[1]; cnsa.Source != "CNSA 2.0" || cnsa.MigrateBy != 2030 || !strings.HasPrefix(cnsa.Citation, "CNSA 2.0") {
			t.Errorf("asset %d CNSA: %+v", i, cnsa)
		}
		if nist := c.Deadlines[0]; nist.Source != "NIST Transition Timelines" || nist.DeprecatedAfter != 2028 || nist.DisallowedAfter != 2032 {
			t.Errorf("asset %d NIST: %+v", i, nist)
		}
		for k := range a[i].Metadata {
			if strings.HasPrefix(k, "pqc") {
				t.Errorf("asset %d: classification written into metadata: %v", i, a[i].Metadata)
			}
		}
	}
	if c := a[2].PQC; c == nil || c.Status != "not_applicable" || c.Deadline != 0 || c.Deadlines != nil {
		t.Errorf("SHA-2: %+v", c)
	}
	if c := a[3].PQC; c == nil || c.Status != "unassessed" || c.Family != "" {
		t.Errorf("HPKE: %+v", c)
	}
	if a[4].PQC != nil {
		t.Errorf("an asset naming no algorithm was classified: %+v", a[4].PQC)
	}
}

// The metadata the hybrid KEM rules emit: the post-quantum half as the family.
func TestAnnotateHybridKEM(t *testing.T) {
	report := &entities.InterimReport{Findings: []entities.Finding{{CryptographicAssets: []entities.CryptographicAsset{
		{Metadata: map[string]string{"algorithmFamily": "ML-KEM", "algorithmName": "X25519MLKEM768", "classicalAlgorithm": "X25519"}},
		{Metadata: map[string]string{"algorithmFamily": "ML-KEM", "algorithmName": "MLKEM768"}},
	}}}}
	Annotate((*oid.ResolvedReport)(report))
	a := report.Findings[0].CryptographicAssets
	if c := a[0].PQC; c == nil || c.Status != "hybrid" || c.Family != "X25519MLKEM768" {
		t.Errorf("hybrid group: %+v", c)
	}
	if c := a[1].PQC; c == nil || c.Status != "safe" || c.Family != "ML-KEM" {
		t.Errorf("pure ML-KEM group: %+v", c)
	}
}

func classified(metadata map[string]string) *entities.PQCClassification {
	return new(Refresher).Current(&entities.CryptographicAsset{Metadata: metadata})
}

// The block and the CBOM properties of each way NIST can date a finding. A
// year or a certainty that is not NIST's must not appear in either.
func TestNISTDates(t *testing.T) {
	const url = "https://csrc.nist.gov/projects/crypto-transitions/timelines"
	for _, tc := range []struct {
		name     string
		metadata map[string]string
		deadline string
		want     map[string]string // the scanoss:pqcNIST* properties but the citation
	}{
		{
			"P-256",
			map[string]string{"algorithmFamily": "ECDSA", "ellipticCurve": "P-256"},
			"2027",
			map[string]string{"Status": "deprecated", "Basis": "exact", "DisallowedAfter": "2027", "URL": url},
		},
		{
			"P-384",
			map[string]string{"algorithmFamily": "ECDSA", "ellipticCurve": "P-384"},
			"2028",
			map[string]string{"Status": "approved", "Basis": "exact", "DeprecatedAfter": "2028", "DisallowedAfter": "2032", "URL": url},
		},
		{
			"unknown curve",
			map[string]string{"algorithmFamily": "ECDSA"},
			"2027",
			map[string]string{"Status": "deprecated", "Basis": "inferred", "Missing": "curve", "DisallowedAfter": "2027", "URL": url},
		},
		{
			"X25519",
			map[string]string{"algorithmFamily": "ECDH", "algorithmName": "X25519"},
			"2030",
			map[string]string{"Status": "undated"},
		},
		{
			"RSA-2048",
			map[string]string{"algorithmFamily": "RSA", "keyLength": "2048"},
			"2028",
			map[string]string{"Status": "approved", "Basis": "exact", "DeprecatedAfter": "2028", "DisallowedAfter": "2032", "URL": url},
		},
		{
			"static RSA suite",
			map[string]string{"assetType": "protocol", "protocolType": "tls", "algorithmName": "TLS_RSA_WITH_AES_128_GCM_SHA256"},
			"2030",
			map[string]string{"Status": "disallowed", "Basis": "exact", "URL": url},
		},
		{"hybrid", map[string]string{"algorithmFamily": "ML-KEM", "algorithmName": "X25519MLKEM768"}, "", map[string]string{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, citation, deadline := map[string]string{}, "", ""
			for _, p := range Properties(classified(tc.metadata)) {
				if p.Name == "scanoss:pqcDeadline" {
					deadline = p.Value
				}
				if p.Name == "scanoss:pqcNISTCitation" {
					citation = p.Value
				} else if key, ok := strings.CutPrefix(p.Name, "scanoss:pqcNIST"); ok {
					got[key] = p.Value
				}
			}
			if !maps.Equal(got, tc.want) || deadline != tc.deadline {
				t.Errorf("deadline %q, NIST %v; want %q, %v", deadline, got, tc.deadline, tc.want)
			}
			if cited := strings.Contains(citation, "Transition Timelines (December 30, 2026)"); cited != (tc.want["URL"] != "") {
				t.Errorf("citation = %q", citation)
			}
		})
	}
}

func TestProperties(t *testing.T) {
	props := map[string]string{}
	for _, p := range Properties(classified(map[string]string{"algorithmFamily": "RSAES-OAEP"})) {
		props[p.Name] = p.Value
	}
	if props["scanoss:pqcStatus"] != "vulnerable" || props["scanoss:pqcFamily"] != "RSA" || props["scanoss:pqcCNSAMigrateBy"] != "2030" ||
		!strings.HasPrefix(props["scanoss:pqcCNSACitation"], "CNSA 2.0") || props["scanoss:pqcDatasetVersion"] == "" {
		t.Errorf("properties = %v", props)
	}
	if Properties(nil) != nil {
		t.Error("nil classification produced properties")
	}
}

func TestCurrent(t *testing.T) {
	metadata := map[string]string{"algorithmFamily": "ECDSA", "ellipticCurve": "P-384"}
	current := classified(metadata)
	old := func(version string) *entities.PQCClassification {
		return &entities.PQCClassification{
			Status: "vulnerable", Family: "ECDSA", Deadline: 2030, DatasetVersion: version,
			Deadlines: []entities.PQCDeadline{{Source: "NIST IR 8547", DeprecatedAfter: 2030, DisallowedAfter: 2035, Citation: "x"}},
		}
	}
	for name, mined := range map[string]*entities.PQCClassification{
		"none": nil, "older": old("1.8.0"), "no version": old(""), "bad version": old("bad"),
		"superseded dates under this version": old(current.DatasetVersion),
		"current":                             current,
	} {
		if c := new(Refresher).Current(&entities.CryptographicAsset{Metadata: metadata, PQC: mined}); !reflect.DeepEqual(c, current) {
			t.Errorf("%s: %+v, want %+v", name, c, current)
		}
	}
	newer := &entities.PQCClassification{Status: "kept", DatasetVersion: "99.0.0"}
	if c := new(Refresher).Current(&entities.CryptographicAsset{Metadata: metadata, PQC: newer}); !reflect.DeepEqual(c, newer) {
		t.Errorf("newer classification replaced: %+v", c)
	}
}

// An asset derived from another one is dated by its own metadata, whatever
// block it copied.
func TestAnnotateIgnoresACopiedBlock(t *testing.T) {
	anchor := classified(map[string]string{"algorithmFamily": "ECDSA", "ellipticCurve": "P-256"})
	report := &entities.InterimReport{Findings: []entities.Finding{{CryptographicAssets: []entities.CryptographicAsset{
		{PQC: anchor, Metadata: map[string]string{"algorithmFamily": "ECDSA", "ellipticCurve": "P-384"}},
		{PQC: anchor, Metadata: map[string]string{"assetType": "related-crypto-material", "materialType": "salt"}},
	}}}}
	Annotate((*oid.ResolvedReport)(report))
	a := report.Findings[0].CryptographicAssets
	if a[0].PQC == nil || a[0].PQC.Deadline != 2028 {
		t.Errorf("P-384: %+v", a[0].PQC)
	}
	if a[1].PQC != nil {
		t.Errorf("salt: %+v", a[1].PQC)
	}
}

func TestCompareSoonest(t *testing.T) {
	// Each one comes before the ones below it.
	order := []*entities.PQCClassification{
		classified(map[string]string{"algorithmName": "TLS_RSA_WITH_AES_128_GCM_SHA256"}),
		classified(map[string]string{"algorithmFamily": "ECDSA"}),
		classified(map[string]string{"algorithmFamily": "ECDSA", "ellipticCurve": "P-256"}),
		classified(map[string]string{"algorithmName": "RSA-PKCS1-1.5"}),
		classified(map[string]string{"algorithmFamily": "RSASSA-PKCS1", "operation": "verify"}),
		classified(map[string]string{"algorithmFamily": "ECDSA", "ellipticCurve": "P-384"}),
		classified(map[string]string{"algorithmFamily": "ECDH", "algorithmName": "X25519"}),
		classified(map[string]string{"algorithmName": "no such algorithm"}),
		classified(map[string]string{"algorithmName": "X25519MLKEM768"}),
		nil,
	}
	if got := strings.Join(order[3].NIST.Missing, ","); got != "key_bits,operation" {
		t.Fatalf("missing = %q, want two facts", got)
	}
	for i, a := range order {
		for j, b := range order {
			if got := CompareSoonest(a, b); got != cmp.Compare(i, j) {
				t.Errorf("CompareSoonest(%+v, %+v) = %d, want %d", a, b, got, cmp.Compare(i, j))
			}
		}
	}
}

// Only what a classification says about dates makes a group mixed.
func TestSame(t *testing.T) {
	ecdsa := func(curve string) *entities.PQCClassification {
		return classified(map[string]string{"algorithmFamily": "ECDSA", "ellipticCurve": curve})
	}
	rsa := func(bits string) *entities.PQCClassification {
		return classified(map[string]string{"algorithmFamily": "RSASSA-PKCS1", "algorithmPrimitive": "signature", "keyLength": bits})
	}
	changed := func(change func(*entities.PQCClassification)) *entities.PQCClassification {
		c := ecdsa("P-384")
		change(c)
		return c
	}
	for name, tc := range map[string]struct {
		a, b *entities.PQCClassification
		same bool
	}{
		"no classifications": {nil, nil, true},
		"one classification": {ecdsa("P-384"), nil, false},
		"P-384 and P-521":    {ecdsa("P-384"), ecdsa("P-521"), true},
		"P-256 and P-384":    {ecdsa("P-256"), ecdsa("P-384"), false},
		"RSA 2048 and 3072":  {rsa("2048"), rsa("3072"), true},
		"RSA 1024 and 2048":  {rsa("1024"), rsa("2048"), false},
		"dataset version":    {ecdsa("P-384"), changed(func(c *entities.PQCClassification) { c.DatasetVersion = "x" }), true},
		"family":             {ecdsa("P-384"), changed(func(c *entities.PQCClassification) { c.Family = "x" }), false},
		"citation":           {ecdsa("P-384"), changed(func(c *entities.PQCClassification) { c.Deadlines[0].Citation = "x" }), false},
		"CNSA 2.0 year":      {ecdsa("P-384"), changed(func(c *entities.PQCClassification) { c.Deadlines[1].MigrateBy++ }), false},
	} {
		if Same(tc.a, tc.b) != tc.same || Same(tc.b, tc.a) != tc.same {
			t.Errorf("%s: Same is not %t", name, tc.same)
		}
	}
}

func TestDateParameter(t *testing.T) {
	for name, tc := range map[string]struct {
		metadata map[string]string
		want     string
	}{
		"curve":                       {map[string]string{"algorithmFamily": "ECDSA", "ellipticCurve": "nist/P-256", "algorithmParameterSetIdentifier": "512"}, "nist/P-256"},
		"curve in the parameter set":  {map[string]string{"algorithmFamily": "ECDSA", "algorithmParameterSetIdentifier": "P-256"}, "P-256"},
		"digest size only":            {map[string]string{"algorithmName": "ECDSA-SHA512", "algorithmFamily": "ECDSA", "algorithmPrimitive": "signature", "algorithmParameterSetIdentifier": "512"}, ""},
		"unknown curve":               {map[string]string{"algorithmFamily": "ECDSA"}, ""},
		"RSA signature":               {map[string]string{"algorithmFamily": "RSASSA-PKCS1", "algorithmPrimitive": "signature", "keyLength": "1024"}, "1024"},
		"RSA signature, unknown size": {map[string]string{"algorithmFamily": "RSASSA-PKCS1", "algorithmPrimitive": "signature"}, ""},
		"RSA key transport":           {map[string]string{"algorithmFamily": "RSAES-PKCS1", "algorithmPrimitive": "pke", "keyLength": "2048"}, ""},
		"no classification":           {map[string]string{"algorithmPrimitive": "signature"}, ""},
	} {
		var r Refresher
		asset := &entities.CryptographicAsset{Metadata: tc.metadata}
		asset.Metadata["assetType"] = "algorithm"
		if got := r.DateParameter(asset, r.Current(asset)); got != tc.want {
			t.Errorf("%s: parameter = %q, want %q", name, got, tc.want)
		}
	}
}

// Two classifications that differ in any field are never equal, or the one a
// component shows would depend on the order of the findings.
func TestCompareSoonestReadsEveryField(t *testing.T) {
	base := func() *entities.PQCClassification {
		return classified(map[string]string{"algorithmFamily": "ECDSA"})
	}
	check := func(name string, pick func(*entities.PQCClassification) reflect.Value) {
		for i := range pick(base()).NumField() {
			changed := base()
			f := pick(changed).Field(i)
			switch {
			case f.CanInt():
				f.SetInt(f.Int() + 1)
			case f.Kind() == reflect.String:
				f.SetString(f.String() + "x")
			default:
				f.SetZero()
			}
			if ab, ba := CompareSoonest(base(), changed), CompareSoonest(changed, base()); ab == 0 || ab != -ba {
				t.Errorf("%s.%s: %d and %d", name, pick(changed).Type().Field(i).Name, ab, ba)
			}
		}
	}
	check("PQC", func(c *entities.PQCClassification) reflect.Value { return reflect.ValueOf(c).Elem() })
	check("NIST", func(c *entities.PQCClassification) reflect.Value { return reflect.ValueOf(c.NIST).Elem() })
	check("Deadline", func(c *entities.PQCClassification) reflect.Value { return reflect.ValueOf(&c.Deadlines[0]).Elem() })
}
