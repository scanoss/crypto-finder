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

package scan

import (
	"path/filepath"
	"testing"

	"github.com/xeipuuv/gojsonschema"
)

// A code asset needs its lines, with or without an origin; an asset of origin
// config may have none.
func TestReportSchemaOriginAndLines(t *testing.T) {
	t.Parallel()

	schemaPath, err := filepath.Abs(filepath.Join("..", "..", "schemas", "interim-report-schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	const rule = `"rules":[{"id":"go.crypto.md5","message":"m","severity":"INFO"}],"match":"m","status":"pending","metadata":{}`
	for _, tc := range []struct {
		name  string
		asset string
		valid bool
	}{
		{"asset written before 1.12, no origin", `{"start_line":3,"end_line":3,` + rule + `}`, true},
		{"code asset", `{"start_line":3,"end_line":3,"origin":"code",` + rule + `}`, true},
		{"config asset without lines", `{"origin":"config","config_entry":{"format":"nginx","path":["http","ssl_protocols"],"offset":12},` + rule + `}`, true},
		{"config asset with lines", `{"start_line":2,"end_line":2,"origin":"config",` + rule + `}`, true},
		{"no lines and no origin", `{` + rule + `}`, false},
		{"code asset without lines", `{"origin":"code",` + rule + `}`, false},
		{"line zero", `{"start_line":0,"end_line":0,"origin":"code",` + rule + `}`, false},
		{"config line zero", `{"start_line":0,"origin":"config",` + rule + `}`, false},
		{"unknown origin", `{"start_line":1,"end_line":1,"origin":"binary",` + rule + `}`, false},
		{"classical with decided_by", `{"start_line":1,"end_line":1,` + rule + `,"classical":{"status":"broken","decided_by":"null-cipher","dataset_version":"1.8.0"}}`, true},
		{"classical with an unknown field", `{"start_line":1,"end_line":1,` + rule + `,"classical":{"status":"broken","decider":"x","dataset_version":"1.8.0"}}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			report := `{"version":"1.12","tool":{"name":"crypto-finder","version":"test"},"findings":[{"file_path":"f","language":"go","cryptographic_assets":[` + tc.asset + `]}]}`
			result, err := gojsonschema.Validate(gojsonschema.NewReferenceLoader("file://"+schemaPath), gojsonschema.NewStringLoader(report))
			if err != nil {
				t.Fatalf("validate: %v", err)
			}
			if result.Valid() != tc.valid {
				t.Errorf("valid = %v, want %v: %v", result.Valid(), tc.valid, result.Errors())
			}
		})
	}
}
