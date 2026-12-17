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

// writeRulesDirCards writes a ruleset directory holding one synthetic v3 card
// rule that matches call.
func writeRulesDirCards(t *testing.T, root, ruleID, call string) {
	t.Helper()
	writeAnnotateCardsFile(t, filepath.Join(root, "cards", "python", "example", "rules.cards"), `format: scanoss-cards/3
rules:
  `+ruleID+`:
    severity: "INFO"
    message: "Example `+call+`"
    crypto:
      assetType: "algorithm"
      algorithmPrimitive: "hash"
cards:
- rule: `+ruleID+`
  match: {call: `+call+`}
`)
}

// Every repeated --rules-dir is detected with, a rule given twice is reported
// once, and only --rules-dir may name several rulesets (#993).
func TestScanRepeatedRulesDir(t *testing.T) {
	if testing.Short() {
		t.Skip("requires a compiled CLI")
	}
	binary := buildProgressCryptoFinder(t)
	dir := t.TempDir()
	project := filepath.Join(dir, "project")
	writeAnnotateCardsFile(t, filepath.Join(project, "app.py"), `import hashlib
import hmac


def digest(data):
    return hashlib.sha256(data).hexdigest()


def mac(key, data):
    return hmac.new(key, data, "sha256").hexdigest()
`)
	a, b := filepath.Join(dir, "rules-a"), filepath.Join(dir, "rules-b")
	writeRulesDirCards(t, a, "example.python.sha256", "hashlib.sha256")
	writeRulesDirCards(t, b, "example.python.hmac", "hmac.new")

	scan := func(args ...string) ([]string, string, error) {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), binary, append(append([]string{"scan", "--no-remote-rules", "--languages", "python"}, args...), project)...)
		cmd.Env = append(progressTestEnv(dir), "VIRTUAL_ENV=")
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		if err := cmd.Run(); err != nil {
			return nil, stderr.String(), err
		}
		var report struct {
			Findings []struct {
				Assets []struct {
					Rules []struct {
						ID string `json:"id"`
					} `json:"rules"`
				} `json:"cryptographic_assets"`
			} `json:"findings"`
		}
		if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
			t.Fatalf("report: %v\n%s", err, stdout.String())
		}
		var ids []string
		for _, f := range report.Findings {
			for _, asset := range f.Assets {
				for _, r := range asset.Rules {
					ids = append(ids, r.ID)
				}
			}
		}
		sort.Strings(ids)
		return ids, stderr.String(), nil
	}
	mustScan := func(args ...string) []string {
		t.Helper()
		ids, stderr, err := scan(args...)
		if err != nil {
			t.Fatalf("scan %v: %v\n%s", args, err, stderr)
		}
		return ids
	}

	both := mustScan("--rules-dir", a, "--rules-dir", b)
	if joined := strings.Join(both, ","); len(both) != 2 || !strings.Contains(joined, ".example.python.hmac") || !strings.Contains(joined, ".example.python.sha256") {
		t.Errorf("two --rules-dir: rule ids = %v, want the hmac and sha256 rules", both)
	}
	once := mustScan("--rules-dir", a)
	if twice := mustScan("--rules-dir", a, "--rules-dir", a); strings.Join(twice, ",") != strings.Join(once, ",") {
		t.Errorf("the same --rules-dir twice: rule ids = %v, want %v", twice, once)
	}

	// A missing --rules-dir is named once in the error.
	if _, stderr, err := scan("--rules-dir", a, "--rules-dir", filepath.Join(dir, "missing")); err == nil || strings.Count(stderr, "does not exist") != 1 {
		t.Errorf("missing --rules-dir: err = %v, want the error once\n%s", err, stderr)
	}

	// --rules keeps naming one ruleset: two rule files still fail.
	ruleFile := func(name string) string {
		path := filepath.Join(dir, name+".yaml")
		writeAnnotateCardsFile(t, path, "rules:\n- id: example.python."+name+"\n  languages: [python]\n  message: Example\n  severity: INFO\n  pattern: hashlib.md5(...)\n")
		return path
	}
	if _, stderr, err := scan("--rules", ruleFile("one"), "--rules", ruleFile("two")); err == nil || !strings.Contains(stderr, "needs one ruleset directory, got 2") {
		t.Errorf("two --rules: err = %v, want the one-ruleset error\n%s", err, stderr)
	}
}
