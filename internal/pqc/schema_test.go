// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: GPL-2.0-only

package pqc

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xeipuuv/gojsonschema"

	"github.com/scanoss/crypto-finder/internal/entities"
	"github.com/scanoss/crypto-finder/internal/oid"
)

// Every kind of block a scan writes is valid against the published schema,
// and the schema refuses a nist field it does not describe.
func TestReportSchemaAllowsNIST(t *testing.T) {
	asset := func(metadata map[string]string) entities.CryptographicAsset {
		return entities.CryptographicAsset{
			StartLine: 1, EndLine: 1, Match: "m", Status: "pending", Metadata: metadata,
			Rules: []entities.RuleInfo{{ID: "go.crypto.test", Message: "m", Severity: "INFO"}},
		}
	}
	report := &entities.InterimReport{
		Version: entities.InterimFormatVersion, Tool: entities.ToolInfo{Name: "crypto-finder", Version: "test"},
		Findings: []entities.Finding{{FilePath: "f", Language: "go", CryptographicAssets: []entities.CryptographicAsset{
			asset(map[string]string{"algorithmFamily": "ECDSA", "ellipticCurve": "P-256"}),
			asset(map[string]string{"algorithmFamily": "ECDSA"}),
			asset(map[string]string{"algorithmName": "TLS_RSA_WITH_AES_128_GCM_SHA256"}),
			asset(map[string]string{"algorithmName": "X25519"}),
			asset(map[string]string{"algorithmName": "X25519MLKEM768"}),
		}}},
	}
	Annotate((*oid.ResolvedReport)(report))
	data, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"basis":"exact"`, `"basis":"inferred","missing":["curve"]`, `"status":"disallowed"`, `"nist":{"status":"undated"}`, `"status":"hybrid"`} {
		if !strings.Contains(string(data), want) {
			t.Errorf("the report lacks %s", want)
		}
	}
	schemaPath, err := filepath.Abs(filepath.Join("..", "..", "schemas", "interim-report-schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	validate := func(report string) *gojsonschema.Result {
		t.Helper()
		result, err := gojsonschema.Validate(gojsonschema.NewReferenceLoader("file://"+schemaPath), gojsonschema.NewStringLoader(report))
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	if result := validate(string(data)); !result.Valid() {
		t.Errorf("invalid: %v", result.Errors())
	}
	if validate(strings.Replace(string(data), `"basis":`, `"base":`, 1)).Valid() {
		t.Error("an unknown nist field is valid")
	}
}
