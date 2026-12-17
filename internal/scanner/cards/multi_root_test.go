package cards

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/scanoss/reach/graphfrag"

	"github.com/scanoss/crypto-finder/internal/entities"
)

// writeCipherCards writes, under root, a v3 card file whose rule id matches
// Cipher.getInstance.
func writeCipherCards(t *testing.T, root, ruleID, message string) {
	t.Helper()
	writeFile(t, filepath.Join(root, "cards", "java", "x", "rules.cards"), `format: scanoss-cards/3
rules:
  `+ruleID+`:
    severity: "INFO"
    message: "`+message+`"
    purl: "pkg:maven/example/lib"
    crypto: {assetType: "algorithm", algorithmFamily: "AES"}
cards:
- rule: `+ruleID+`
  match: {call: javax.crypto.Cipher.getInstance}
`)
}

// scanRoots scans the cipher fragment with the given ruleset directories and
// returns the rule ids reported, sorted.
func scanRoots(t *testing.T, opts Options, roots ...string) ([]string, error) {
	t.Helper()
	opts.Fragment = func(string) (graphfrag.GraphFragmentExport, error) { return cipherFragment(), nil }
	opts.Ruleset = func() ([]string, error) { return roots, nil }
	rulePaths := make([]string, 0, len(roots))
	for _, root := range roots {
		rulePaths = append(rulePaths, filepath.Join(root, "cards", "java"))
	}
	report, err := NewScannerFactory(opts)().Scan(t.Context(), t.TempDir(), rulePaths, entities.ToolInfo{Name: "cards", Version: "test"})
	if err != nil {
		return nil, err
	}
	var ids []string
	for _, finding := range report.Findings {
		for _, asset := range finding.CryptographicAssets {
			for _, r := range asset.Rules {
				ids = append(ids, r.ID)
			}
		}
	}
	sort.Strings(ids)
	return ids, nil
}

// Every repeated --rules-dir is detected with: two directories report the
// rules of both.
func TestScanMatchesEveryRulesetDirectory(t *testing.T) {
	a, b := t.TempDir(), t.TempDir()
	writeCipherCards(t, a, "java.test.cipher-a", "from a")
	writeCipherCards(t, b, "java.test.cipher-b", "from b")
	ids, err := scanRoots(t, Options{}, a, b)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"x.java.test.cipher-a", "x.java.test.cipher-b"}; strings.Join(ids, ",") != strings.Join(want, ",") {
		t.Errorf("rule ids = %v, want %v", ids, want)
	}
}

// A rule two directories hold, or one directory given twice, is reported
// once, as with a single directory.
func TestScanReportsARepeatedRuleOnce(t *testing.T) {
	a, b := t.TempDir(), t.TempDir()
	writeCipherCards(t, a, "java.test.cipher-aes", "AES")
	writeCipherCards(t, b, "java.test.cipher-aes", "AES")
	single, err := scanRoots(t, Options{}, a)
	if err != nil {
		t.Fatal(err)
	}
	for name, roots := range map[string][]string{"two copies": {a, b}, "same twice": {a, a}} {
		ids, err := scanRoots(t, Options{}, roots...)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Join(ids, ",") != strings.Join(single, ",") {
			t.Errorf("%s: rule ids = %v, want %v", name, ids, single)
		}
	}
}

// An index or cards directory override names one ruleset's own, so it is
// refused with several.
func TestScanRefusesOverridesWithSeveralDirectories(t *testing.T) {
	a, b := t.TempDir(), t.TempDir()
	writeCipherCards(t, a, "java.test.cipher-a", "from a")
	writeCipherCards(t, b, "java.test.cipher-b", "from b")
	for name, opts := range map[string]Options{"index": {IndexPath: "index.json"}, "cards": {CardsDir: a}} {
		if _, err := scanRoots(t, opts, a, b); err == nil || !strings.Contains(err.Error(), "--cards-index and --cards-dir take one ruleset directory") {
			t.Errorf("%s: err = %v, want the override refused", name, err)
		}
	}
}

// A rule id two directories define differently is warned about once; one
// defined the same way is not.
func TestScanWarnsOnConflictingRuleIDs(t *testing.T) {
	var logs bytes.Buffer
	saved := log.Logger
	log.Logger = zerolog.New(&logs)
	t.Cleanup(func() { log.Logger = saved })
	a, b, c := t.TempDir(), t.TempDir(), t.TempDir()
	writeCipherCards(t, a, "java.test.cipher-aes", "AES")
	writeCipherCards(t, b, "java.test.cipher-aes", "AES")
	writeCipherCards(t, c, "java.test.cipher-aes", "AES, other text")
	if _, err := scanRoots(t, Options{}, a, b); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(logs.String(), "define this rule id differently") {
		t.Errorf("same rule in two directories warned: %s", logs.String())
	}
	if _, err := scanRoots(t, Options{}, a, b, c); err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(logs.String(), "define this rule id differently"); n != 1 {
		t.Errorf("%d conflict warnings, want 1: %s", n, logs.String())
	}
}

// With three or more definitions of an id, the warning names the one the
// findings use and lists every differing one; a copy of the used one is not
// listed.
func TestRuleMetadataWarningNamesTheUsedDefinition(t *testing.T) {
	var logs bytes.Buffer
	saved := log.Logger
	log.Logger = zerolog.New(&logs)
	t.Cleanup(func() { log.Logger = saved })
	root := t.TempDir()
	for dir, message := range map[string]string{"a": "AES", "bb": "AES, other text", "ccc": "AES, third text", "dd": "AES"} {
		writeFile(t, filepath.Join(root, dir, "rules.cards"), `format: scanoss-cards/3
rules:
  java.test.cipher-aes:
    severity: "INFO"
    message: "`+message+`"
    crypto: {assetType: "algorithm"}
`)
	}
	byID, err := ruleMetadata([]string{root})
	if err != nil {
		t.Fatal(err)
	}
	if got := byID["java.test.cipher-aes"].Message; got != "AES" {
		t.Errorf("findings use %q, want the definition in a/", got)
	}
	var warning struct {
		Rule    string   `json:"rule"`
		Used    string   `json:"used"`
		Ignored []string `json:"ignored"`
	}
	lines := strings.Split(strings.TrimSpace(logs.String()), "\n")
	if len(lines) != 1 {
		t.Fatalf("%d log lines, want one warning: %s", len(lines), logs.String())
	}
	if err := json.Unmarshal([]byte(lines[0]), &warning); err != nil {
		t.Fatal(err)
	}
	if warning.Used != "a.java.test.cipher-aes" || strings.Join(warning.Ignored, ",") != "bb.java.test.cipher-aes,ccc.java.test.cipher-aes" {
		t.Errorf("warning = %+v, want used a/ and ignored bb/, ccc/", warning)
	}
}
