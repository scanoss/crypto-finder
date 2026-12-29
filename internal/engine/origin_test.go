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

package engine

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/scanoss/crypto-finder/internal/entities"
	"github.com/scanoss/crypto-finder/internal/rules"
	"github.com/scanoss/crypto-finder/internal/scanner"
)

// Without config files a scan reports code only, with lines on every asset;
// reading them adds config assets and leaves code findings alone.
func TestConfigFilesLeaveCodeFindingsAlone(t *testing.T) {
	dir := t.TempDir()
	for name, body := range map[string]string{
		"deploy/nginx/nginx.conf": "http { server { ssl_protocols TLSv1.2; ssl_ecdh_curve X25519; } }\n",
		"deploy/openssl.cnf":      "[system_default_sect]\nMinProtocol = TLSv1.2\nGroups = X25519MLKEM768:X25519\n",
		"main.go":                 "package main\n",
	} {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	code := &mockScanner{scanFunc: func(_ context.Context, _ string, _ []string, tool entities.ToolInfo) (*entities.InterimReport, error) {
		return &entities.InterimReport{Tool: tool, Findings: []entities.Finding{{
			FilePath: "main.go", Language: "go",
			CryptographicAssets: []entities.CryptographicAsset{{
				StartLine: 3, EndLine: 3, Match: "md5.New()",
				Rules: []entities.RuleInfo{{ID: "go.crypto.md5"}}, Metadata: map[string]string{"algorithmName": "MD5"},
			}},
		}}}, nil
	}}
	scan := func(configFiles bool) *entities.InterimReport {
		registry := scanner.NewRegistry()
		registry.Register("test-scanner", code)
		o := NewOrchestrator(&mockDetector{}, rules.NewManager(&mockRuleSource{}), registry)
		report, err := o.Scan(context.Background(), ScanOptions{Target: dir, ScannerName: "test-scanner", LanguageHint: []string{"go"}, ConfigFiles: configFiles})
		if err != nil {
			t.Fatal(err)
		}
		EnsureFindingSources(report)
		return report
	}
	byOrigin := func(r *entities.InterimReport, origin string) []entities.CryptographicAsset {
		var out []entities.CryptographicAsset
		for _, f := range r.Findings {
			for _, a := range f.CryptographicAssets {
				if a.Origin == origin {
					out = append(out, a)
				}
			}
		}
		return out
	}

	plain := scan(false)
	for _, f := range plain.Findings {
		for _, a := range f.CryptographicAssets {
			if a.Origin != entities.OriginCode {
				t.Errorf("%s: origin %q without config files", f.FilePath, a.Origin)
			}
			if a.StartLine < 1 || a.EndLine < a.StartLine {
				t.Errorf("%s: code asset at lines %d-%d", f.FilePath, a.StartLine, a.EndLine)
			}
		}
	}
	withFiles := scan(true)
	if len(byOrigin(withFiles, entities.OriginConfig)) == 0 {
		t.Fatal("no config asset: the check above proves nothing")
	}
	if !reflect.DeepEqual(byOrigin(plain, entities.OriginCode), byOrigin(withFiles, entities.OriginCode)) {
		t.Error("config files changed code findings")
	}
}
