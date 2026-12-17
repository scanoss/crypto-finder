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

package output

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/scanoss/crypto-finder/internal/entities"
	"github.com/scanoss/crypto-finder/internal/oid"
)

var _ func(*WriterFactory, string) (ResolvedWriter, error) = (*WriterFactory).GetWriter

func preparedReport(t *testing.T, report *entities.InterimReport) *oid.ResolvedReport {
	t.Helper()
	prepared, err := oid.NewDefaultResolver().PrepareReport(report)
	if err != nil {
		t.Fatal(err)
	}
	return prepared.ReportClone()
}

func createTestReport() *entities.InterimReport {
	return &entities.InterimReport{
		Version: "1.0",
		Tool: entities.ToolInfo{
			Name:    "crypto-finder",
			Version: "1.0.0",
		},
		Findings: []entities.Finding{
			{
				FilePath: "test.go",
				Language: "go",
				CryptographicAssets: []entities.CryptographicAsset{
					{
						StartLine: 10,
						EndLine:   10,
						Match:     "AES.encrypt",
						Rules: []entities.RuleInfo{{
							ID:       "go.crypto.aes",
							Message:  "AES usage detected",
							Severity: "INFO",
						}},
						Status: "pending",
						Metadata: map[string]string{
							"assetType": "algorithm",
							"algorithm": "AES",
							"mode":      "CBC",
							"keyLength": "256",
						},
					},
				},
			},
		},
	}
}

func TestJSONWriter_WriteToFile(t *testing.T) {
	t.Parallel()

	report := createTestReport()
	tempDir := t.TempDir()
	outputFile := filepath.Join(tempDir, "output.json")

	writer := &JSONWriter{}
	err := writer.WriteResolved(preparedReport(t, report), outputFile)
	if err != nil {
		t.Fatalf("Write() failed: %v", err)
	}

	// Verify file was created
	if _, err := os.Stat(outputFile); os.IsNotExist(err) {
		t.Error("Output file was not created")
	}

	// Verify content is valid JSON
	data, err := os.ReadFile(outputFile)
	if err != nil {
		t.Fatalf("Failed to read output file: %v", err)
	}

	var parsedReport entities.InterimReport
	if err := json.Unmarshal(data, &parsedReport); err != nil {
		t.Fatalf("Output is not valid JSON: %v", err)
	}

	// Verify basic structure
	if parsedReport.Version != report.Version {
		t.Errorf("Version mismatch: expected %s, got %s", report.Version, parsedReport.Version)
	}

	if len(parsedReport.Findings) != len(report.Findings) {
		t.Errorf("Findings count mismatch: expected %d, got %d", len(report.Findings), len(parsedReport.Findings))
	}
}

func TestJSONWriter_WriteToStdout(t *testing.T) {
	t.Parallel()

	report := createTestReport()

	writer := &JSONWriter{}
	// Write to stdout (empty string)
	err := writer.WriteResolved(preparedReport(t, report), "")
	if err != nil {
		t.Fatalf("Write() to stdout failed: %v", err)
	}
}

func TestJSONWriter_WriteNilReport(t *testing.T) {
	t.Parallel()

	tempDir := t.TempDir()
	outputFile := filepath.Join(tempDir, "output.json")

	writer := &JSONWriter{}
	err := writer.WriteResolved(nil, outputFile)

	if err == nil {
		t.Fatal("Expected error for nil report")
	}
}

func TestJSONWriter_RejectsUnpreparedOIDClaims(t *testing.T) {
	report := createTestReport()
	report.Findings[0].CryptographicAssets[0].OID = "1.2.840.113549.2"
	prepared := preparedReport(t, report)
	if got := prepared.Findings[0].CryptographicAssets[0].OID; got != "" {
		t.Fatalf("prepared report retained rejected OID claim %q", got)
	}
	if err := NewJSONWriter().WriteResolved(prepared, filepath.Join(t.TempDir(), "report.json")); err != nil {
		t.Fatalf("WriteResolved() error = %v", err)
	}
}

func TestJSONWriter_CompactFormat(t *testing.T) {
	t.Parallel()

	report := createTestReport()
	tempDir := t.TempDir()
	outputFile := filepath.Join(tempDir, "compact.json")

	writer := &JSONWriter{PrettyPrint: false}
	err := writer.WriteResolved(preparedReport(t, report), outputFile)
	if err != nil {
		t.Fatalf("Write() failed: %v", err)
	}

	// Read and verify it's compact (no extra whitespace)
	data, err := os.ReadFile(outputFile)
	if err != nil {
		t.Fatalf("Failed to read output file: %v", err)
	}

	// Compact JSON should not have newlines within the structure
	// (only the final newline added by Write())
	dataStr := string(data)
	// Remove the trailing newline for this check
	dataStr = dataStr[:len(dataStr)-1]

	// Count newlines - compact JSON shouldn't have any internal newlines
	newlineCount := 0
	for _, ch := range dataStr {
		if ch == '\n' {
			newlineCount++
		}
	}

	if newlineCount > 0 {
		t.Errorf("Expected compact JSON with no internal newlines, found %d newlines", newlineCount)
	}
}

func TestJSONWriter_CreatesParentDir(t *testing.T) {
	t.Parallel()

	report := createTestReport()
	outputFile := filepath.Join(t.TempDir(), "nested", "output.json")

	writer := NewJSONWriter()
	if err := writer.WriteResolved(preparedReport(t, report), outputFile); err != nil {
		t.Fatalf("Write() failed: %v", err)
	}
	if _, err := os.Stat(outputFile); err != nil {
		t.Fatalf("output file was not created: %v", err)
	}
}

func TestJSONWriter_WriteFileError(t *testing.T) {
	t.Parallel()

	report := createTestReport()
	tempDir := t.TempDir()
	// Create a subdirectory and use it as the output path (not a file inside it)
	dirPath := filepath.Join(tempDir, "outputdir")
	if err := os.MkdirAll(dirPath, 0o755); err != nil {
		t.Fatalf("Failed to create directory: %v", err)
	}

	writer := NewJSONWriter()
	// Attempting to write to a directory path will fail deterministically
	err := writer.WriteResolved(preparedReport(t, report), dirPath)
	if err == nil {
		t.Fatal("Expected error when writing to directory path")
	}
}

func TestCycloneDXWriter_CreatesParentDir(t *testing.T) {
	t.Parallel()

	report := createTestReport()
	outputFile := filepath.Join(t.TempDir(), "nested", "output.cdx.json")

	writer := NewCycloneDXWriter()
	if err := writer.WriteResolved(preparedReport(t, report), outputFile); err != nil {
		t.Fatalf("Write() failed: %v", err)
	}
	if _, err := os.Stat(outputFile); err != nil {
		t.Fatalf("output file was not created: %v", err)
	}
}

func TestCycloneDXWriter_WriteFileError(t *testing.T) {
	t.Parallel()

	report := createTestReport()
	tempDir := t.TempDir()
	// Create a subdirectory and use it as the output path (not a file inside it)
	dirPath := filepath.Join(tempDir, "outputdir")
	if err := os.MkdirAll(dirPath, 0o755); err != nil {
		t.Fatalf("Failed to create directory: %v", err)
	}

	writer := NewCycloneDXWriter()
	// Attempting to write to a directory path will fail deterministically
	err := writer.WriteResolved(preparedReport(t, report), dirPath)
	if err == nil {
		t.Fatal("Expected error when writing to directory path")
	}
}

func TestCycloneDXWriter_WriteToFile(t *testing.T) {
	t.Parallel()

	report := createTestReport()
	tempDir := t.TempDir()
	outputFile := filepath.Join(tempDir, "output.cdx.json")

	writer := NewCycloneDXWriter()
	err := writer.WriteResolved(preparedReport(t, report), outputFile)
	if err != nil {
		t.Fatalf("Write() failed: %v", err)
	}

	// Verify file was created
	if _, err := os.Stat(outputFile); os.IsNotExist(err) {
		t.Error("Output file was not created")
	}

	// Verify content is valid JSON
	data, err := os.ReadFile(outputFile)
	if err != nil {
		t.Fatalf("Failed to read output file: %v", err)
	}

	var cdxBom map[string]interface{}
	if err := json.Unmarshal(data, &cdxBom); err != nil {
		t.Fatalf("Output is not valid JSON: %v", err)
	}

	// Verify basic CycloneDX structure
	if cdxBom["bomFormat"] != "CycloneDX" {
		t.Error("Missing or incorrect bomFormat field")
	}

	if cdxBom["specVersion"] == nil {
		t.Error("Missing specVersion field")
	}

	if cdxBom["components"] == nil {
		t.Error("Missing components field")
	}
}

// Each CycloneDX format writes its own spec version, and only that one.
func TestCycloneDXFormatsWriteTheirSpecVersion(t *testing.T) {
	t.Parallel()

	for format, want := range map[string]string{"cyclonedx": "1.7", "cyclonedx16": "1.6"} {
		writer, err := NewWriterFactory().GetWriter(format)
		if err != nil {
			t.Fatalf("GetWriter(%q): %v", format, err)
		}
		outputFile := filepath.Join(t.TempDir(), "output.cdx.json")
		if err := writer.WriteResolved(preparedReport(t, createTestReport()), outputFile); err != nil {
			t.Fatalf("%s: WriteResolved: %v", format, err)
		}
		data, err := os.ReadFile(outputFile)
		if err != nil {
			t.Fatal(err)
		}
		var bom struct {
			SpecVersion string `json:"specVersion"`
		}
		if err := json.Unmarshal(data, &bom); err != nil {
			t.Fatalf("%s: output is not JSON: %v", format, err)
		}
		if bom.SpecVersion != want {
			t.Errorf("%s: specVersion %q, want %s", format, bom.SpecVersion, want)
		}
	}
}

func TestCycloneDXWriter_WriteToStdout(t *testing.T) {
	t.Parallel()

	report := createTestReport()

	writer := NewCycloneDXWriter()
	// Write to stdout (empty string)
	err := writer.WriteResolved(preparedReport(t, report), "")
	if err != nil {
		t.Fatalf("Write() to stdout failed: %v", err)
	}
}

func TestCycloneDXWriter_WriteNilReport(t *testing.T) {
	t.Parallel()

	tempDir := t.TempDir()
	outputFile := filepath.Join(tempDir, "output.cdx.json")

	writer := NewCycloneDXWriter()
	err := writer.WriteResolved(nil, outputFile)

	if err == nil {
		t.Fatal("Expected error for nil report")
	}
}

func TestWriterFactory_GetJSONWriter(t *testing.T) {
	t.Parallel()

	factory := NewWriterFactory()
	writer, err := factory.GetWriter("json")
	if err != nil {
		t.Fatalf("GetWriter(\"json\") failed: %v", err)
	}

	if writer == nil {
		t.Fatal("GetWriter(\"json\") returned nil")
	}

	// Verify it's a JSONWriter
	if _, ok := writer.(*JSONWriter); !ok {
		t.Error("Expected JSONWriter type")
	}
}

func TestWriterFactory_GetCycloneDXWriter(t *testing.T) {
	t.Parallel()

	factory := NewWriterFactory()
	writer, err := factory.GetWriter("cyclonedx")
	if err != nil {
		t.Fatalf("GetWriter(\"cyclonedx\") failed: %v", err)
	}

	if writer == nil {
		t.Fatal("GetWriter(\"cyclonedx\") returned nil")
	}

	// Verify it's a CycloneDXWriter
	if _, ok := writer.(*CycloneDXWriter); !ok {
		t.Error("Expected CycloneDXWriter type")
	}
}

func TestWriterFactory_GetUnsupportedFormat(t *testing.T) {
	t.Parallel()

	factory := NewWriterFactory()
	_, err := factory.GetWriter("unsupported")

	if err == nil {
		t.Fatal("Expected error for unsupported format")
	}
}

func TestJSONWriter_EmptyFindings(t *testing.T) {
	t.Parallel()

	report := &entities.InterimReport{
		Version: "1.0",
		Tool: entities.ToolInfo{
			Name:    "crypto-finder",
			Version: "1.0.0",
		},
		Findings: []entities.Finding{},
	}

	tempDir := t.TempDir()
	outputFile := filepath.Join(tempDir, "empty.json")

	writer := &JSONWriter{}
	err := writer.WriteResolved(preparedReport(t, report), outputFile)
	if err != nil {
		t.Fatalf("Write() failed: %v", err)
	}

	// Verify file was created
	data, err := os.ReadFile(outputFile)
	if err != nil {
		t.Fatalf("Failed to read output file: %v", err)
	}

	var parsedReport entities.InterimReport
	if err := json.Unmarshal(data, &parsedReport); err != nil {
		t.Fatalf("Output is not valid JSON: %v", err)
	}

	if len(parsedReport.Findings) != 0 {
		t.Errorf("Expected 0 findings, got %d", len(parsedReport.Findings))
	}
}

func TestCycloneDXWriter_EmptyFindings(t *testing.T) {
	t.Parallel()

	report := &entities.InterimReport{
		Version: "1.0",
		Tool: entities.ToolInfo{
			Name:    "crypto-finder",
			Version: "1.0.0",
		},
		Findings: []entities.Finding{},
	}

	tempDir := t.TempDir()
	outputFile := filepath.Join(tempDir, "empty.cdx.json")

	writer := NewCycloneDXWriter()
	err := writer.WriteResolved(preparedReport(t, report), outputFile)
	if err != nil {
		t.Fatalf("Write() failed: %v", err)
	}

	// Verify file was created with valid structure
	data, err := os.ReadFile(outputFile)
	if err != nil {
		t.Fatalf("Failed to read output file: %v", err)
	}

	var cdxBom map[string]interface{}
	if err := json.Unmarshal(data, &cdxBom); err != nil {
		t.Fatalf("Output is not valid JSON: %v", err)
	}

	// Should have valid structure even with no findings
	if cdxBom["bomFormat"] != "CycloneDX" {
		t.Error("Missing or incorrect bomFormat field")
	}
}
