// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: GPL-2.0-only

package pqc

import (
	"reflect"
	"slices"
	"strings"
	"testing"

	pqcdataset "github.com/scanoss/crypto-pqc-dataset"

	"github.com/scanoss/crypto-finder/internal/entities"
	"github.com/scanoss/crypto-finder/internal/oid"
)

func assessed(metadata map[string]string) *entities.ClassicalAssessment {
	return new(Refresher).CurrentClassical(&entities.CryptographicAsset{Metadata: metadata})
}

// Invented metadata in the shape the rules emit; the verdicts are the
// dataset's.
func TestClassifyClassical(t *testing.T) {
	for _, tc := range []struct {
		name     string
		metadata map[string]string
		status   string
		family   string
		missing  []string
		cited    bool
	}{
		{"MD5", map[string]string{"assetType": "algorithm", "algorithmFamily": "MD5", "algorithmPrimitive": "hash"}, "broken", "MD5", nil, true},
		{"HMAC-SHA1", map[string]string{"assetType": "algorithm", "algorithmName": "HMAC-SHA1", "algorithmPrimitive": "mac"}, "deprecated", "SHA-1", nil, true},
		{"AES-ECB", map[string]string{"assetType": "algorithm", "algorithmFamily": "AES", "algorithmMode": "ecb", "keyLength": "128"}, "deprecated", "AES", nil, true},
		{"RSA-1024", map[string]string{"assetType": "algorithm", "algorithmFamily": "RSA", "keyLength": "1024"}, "deprecated", "RSA", nil, true},
		{"RSA-3072", map[string]string{"assetType": "algorithm", "algorithmFamily": "RSA", "keyLength": "3072"}, "acceptable", "RSA", nil, false},
		{"RSA key material", map[string]string{"assetType": "related-crypto-material", "materialAlgorithm": "RSA", "materialSize": "1024"}, "deprecated", "RSA", nil, true},
		{"RSA, no size", map[string]string{"assetType": "algorithm", "algorithmFamily": "RSA"}, "unassessed", "RSA", []string{"key_bits"}, false},
		{"AES-GCM", map[string]string{"assetType": "algorithm", "algorithmFamily": "AES", "algorithmMode": "gcm", "keyLength": "256"}, "acceptable", "AES", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := assessed(tc.metadata)
			if a == nil {
				t.Fatal("no assessment")
			}
			if a.Status != tc.status || a.Family != tc.family || !slices.Equal(a.Missing, tc.missing) || a.DatasetVersion != pqcdataset.Version() {
				t.Errorf("got %s %s %v %q (%s); want %s %s %v", a.Status, a.Family, a.Missing, a.DatasetVersion, a.Reason, tc.status, tc.family, tc.missing)
			}
			if tc.cited != (len(a.Citations) > 0) {
				t.Errorf("citations = %+v, want cited=%v", a.Citations, tc.cited)
			}
			for _, c := range a.Citations {
				if c.Document == "" || !strings.HasPrefix(c.URL, "https://") {
					t.Errorf("citation %+v lacks a document or an https URL", c)
				}
			}
			if a.Status != "acceptable" && a.Reason == "" {
				t.Errorf("%s without a reason", a.Status)
			}
		})
	}
	if a := assessed(map[string]string{"api": "no algorithm identity"}); a != nil {
		t.Errorf("an asset naming no algorithm was assessed: %+v", a)
	}
}

// The classical axis is written beside the PQC one and never replaces it:
// MD5 stays not_applicable to PQC and reads broken.
func TestAnnotateClassical(t *testing.T) {
	report := &entities.InterimReport{Findings: []entities.Finding{{CryptographicAssets: []entities.CryptographicAsset{
		{Metadata: map[string]string{"assetType": "algorithm", "algorithmFamily": "MD5"}},
		{Metadata: map[string]string{"api": "no algorithm identity"}},
	}}}}
	Annotate((*oid.ResolvedReport)(report))
	a := report.Findings[0].CryptographicAssets
	if a[0].PQC == nil || a[0].PQC.Status != "not_applicable" || a[0].Classical == nil || a[0].Classical.Status != "broken" {
		t.Errorf("MD5: pqc %+v, classical %+v", a[0].PQC, a[0].Classical)
	}
	if a[1].Classical != nil {
		t.Errorf("an asset naming no algorithm was assessed: %+v", a[1].Classical)
	}
}

func TestCurrentClassical(t *testing.T) {
	metadata := map[string]string{"algorithmFamily": "MD5"}
	for _, version := range []string{"0.9.0", "", "bad"} {
		asset := &entities.CryptographicAsset{Metadata: metadata, Classical: &entities.ClassicalAssessment{Status: "acceptable", DatasetVersion: version}}
		if a := new(Refresher).CurrentClassical(asset); a == nil || a.Status != "broken" {
			t.Errorf("version %q: not recomputed: %+v", version, a)
		}
	}
	newer := &entities.ClassicalAssessment{Status: "kept", DatasetVersion: "99.0.0"}
	if a := new(Refresher).CurrentClassical(&entities.CryptographicAsset{Metadata: metadata, Classical: newer}); !reflect.DeepEqual(a, newer) {
		t.Errorf("newer assessment replaced: %+v", a)
	}
	if a := new(Refresher).CurrentClassical(&entities.CryptographicAsset{Metadata: metadata}); a == nil || a.Status != "broken" {
		t.Errorf("a report from before 1.11 was not assessed: %+v", a)
	}
}

func TestClassicalProperties(t *testing.T) {
	props := map[string][]string{}
	for _, p := range ClassicalProperties(assessed(map[string]string{"algorithmFamily": "MD5"})) {
		props[p.Name] = append(props[p.Name], p.Value)
	}
	if got := props["scanoss:classicalStatus"]; !slices.Equal(got, []string{"broken"}) {
		t.Errorf("status = %v", got)
	}
	if got := props["scanoss:classicalFamily"]; !slices.Equal(got, []string{"MD5"}) {
		t.Errorf("family = %v", got)
	}
	if got := props["scanoss:classicalDecidedBy"]; !slices.Equal(got, []string{"MD5"}) {
		t.Errorf("decided_by = %v", got)
	}
	if len(props["scanoss:classicalReason"]) != 1 || len(props["scanoss:classicalCitation"]) == 0 || len(props["scanoss:classicalDatasetVersion"]) != 1 {
		t.Errorf("properties = %v", props)
	}
	for _, c := range props["scanoss:classicalCitation"] {
		if !strings.Contains(c, " <https://") || !strings.HasSuffix(c, ">") {
			t.Errorf("citation %q is not \"document, section <url>\"", c)
		}
	}
	if _, ok := props["scanoss:classicalMissing"]; ok {
		t.Errorf("MD5 lists missing facts: %v", props)
	}

	unassessed := map[string]string{}
	for _, p := range ClassicalProperties(assessed(map[string]string{"algorithmFamily": "RSA"})) {
		unassessed[p.Name] = p.Value
	}
	if unassessed["scanoss:classicalStatus"] != "unassessed" || unassessed["scanoss:classicalMissing"] != "key_bits" {
		t.Errorf("RSA without a size = %v", unassessed)
	}
	if ClassicalProperties(nil) != nil {
		t.Error("nil assessment produced properties")
	}
}

// decided_by names the family, or what decided a status that is no family.
func TestClassicalDecidedBy(t *testing.T) {
	tls := func(extra map[string]string) map[string]string {
		m := map[string]string{"assetType": "protocol", "protocolType": "tls"}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	for _, tc := range []struct {
		name     string
		metadata map[string]string
		want     string
	}{
		{"TLSv1", tls(map[string]string{"algorithmName": "TLSv1", "protocolVersion": "1.0"}), "TLS 1.0"},
		{"NULL-SHA", tls(map[string]string{"algorithmName": "NULL-SHA", "protocolCipherSuites": "NULL-SHA"}), "null-cipher"},
		{"EXP-RC4-MD5", tls(map[string]string{"algorithmName": "EXP-RC4-MD5", "protocolCipherSuites": "EXP-RC4-MD5"}), "export"},
		{"MD5", map[string]string{"assetType": "algorithm", "algorithmFamily": "MD5", "algorithmPrimitive": "hash"}, "MD5"},
	} {
		if a := assessed(tc.metadata); a == nil || a.DecidedBy != tc.want {
			t.Errorf("%s: decided_by of %+v, want %q", tc.name, a, tc.want)
		}
	}
	if a := assessed(map[string]string{"api": "no algorithm identity"}); a != nil {
		t.Errorf("an asset naming no algorithm was assessed: %+v", a)
	}
}

// A current assessment written without decided_by gets it when this dataset
// agrees with its verdict, and is left alone when it does not.
func TestCurrentClassicalFillsDecidedBy(t *testing.T) {
	metadata := map[string]string{"assetType": "algorithm", "algorithmFamily": "MD5"}
	old := &entities.ClassicalAssessment{Status: "broken", Family: "MD5", DatasetVersion: pqcdataset.Version()}
	if a := new(Refresher).CurrentClassical(&entities.CryptographicAsset{Metadata: metadata, Classical: old}); a.DecidedBy != "MD5" || old.DecidedBy != "" {
		t.Errorf("got %+v, stored %+v", a, old)
	}
	other := &entities.ClassicalAssessment{Status: "acceptable", Family: "MD5", DatasetVersion: pqcdataset.Version()}
	if a := new(Refresher).CurrentClassical(&entities.CryptographicAsset{Metadata: metadata, Classical: other}); !reflect.DeepEqual(a, other) {
		t.Errorf("a disagreeing assessment was changed: %+v", a)
	}
}
