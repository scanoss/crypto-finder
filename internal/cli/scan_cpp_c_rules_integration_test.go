package cli

import (
	"bytes"
	"encoding/json"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// A C++ scan reports the findings of the C rules even when the ruleset also
// has C++ rules (#994).
func TestScanCPPReportsTheCRules(t *testing.T) {
	if testing.Short() {
		t.Skip("requires a compiled CLI")
	}
	binary := buildProgressCryptoFinder(t)
	dir := t.TempDir()
	project := filepath.Join(dir, "project")
	writeAnnotateCardsFile(t, filepath.Join(project, "main.cpp"), `#include <openssl/sha.h>
#include <openssl/hmac.h>

void digest(const unsigned char *data, size_t n, unsigned char *out) {
    SHA256(data, n, out);
}

void mac(const void *key, int klen, const unsigned char *data, size_t n, unsigned char *out, unsigned int *olen) {
    HMAC(EVP_sha256(), key, klen, data, n, out, olen);
}
`)
	rules := filepath.Join(dir, "rules")
	card := func(lang, ruleID, pattern string) {
		writeAnnotateCardsFile(t, filepath.Join(rules, "cards", lang, "example", "rules.cards"), `format: scanoss-cards/3
rules:
  `+ruleID+`:
    severity: "INFO"
    message: "Example"
    crypto:
      assetType: "algorithm"
      algorithmPrimitive: "hash"
cards:
- rule: `+ruleID+`
  `+lang+`:
    patterns:
    - pattern: `+pattern+`
`)
	}
	card("c", "example.c.sha256", "SHA256(...)")
	card("cpp", "example.cpp.hmac", "HMAC(...)")

	cmd := exec.CommandContext(t.Context(), binary, "scan", "--no-remote-rules", "--languages", "cpp", "--rules-dir", rules, project)
	cmd.Env = progressTestEnv(dir)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("scan: %v\n%s", err, stderr.String())
	}
	var report struct {
		Findings []struct {
			Assets []struct {
				Line  int `json:"start_line"`
				Rules []struct {
					ID string `json:"id"`
				} `json:"rules"`
			} `json:"cryptographic_assets"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
		t.Fatalf("report: %v\n%s", err, stdout.String())
	}
	var got []string
	for _, f := range report.Findings {
		for _, asset := range f.Assets {
			for _, r := range asset.Rules {
				got = append(got, r.ID)
			}
		}
	}
	sort.Strings(got)
	if joined := strings.Join(got, ","); len(got) != 2 || !strings.HasSuffix(got[0], "example.c.sha256") || !strings.HasSuffix(got[1], "example.cpp.hmac") {
		t.Errorf("rule ids = %s, want the C sha256 rule and the C++ hmac rule", joined)
	}
}
