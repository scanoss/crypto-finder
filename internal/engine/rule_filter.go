package engine

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/rs/zerolog/log"

	"github.com/scanoss/crypto-finder/internal/cache"
	"github.com/scanoss/crypto-finder/internal/config"
	"github.com/scanoss/crypto-finder/internal/rules"
	"github.com/scanoss/crypto-finder/internal/rules/rulejson"
	"github.com/scanoss/crypto-finder/internal/scanner/cards"
)

// ruleFile is a minimal representation of a semgrep rule file, used only to
// extract the languages field for filtering.
type ruleFile struct {
	Rules []struct {
		Languages []string `yaml:"languages"`
	} `yaml:"rules"`
}

// ruleLoadDocuments shares one YAML parse per rule file between the language
// filter and the parameterCondition gate, which read the same ruleset while
// rules load. It keeps only their small views.
var ruleLoadDocuments = rules.NewDocuments(new(ruleFile), rules.ParameterConditionView())

// ruleLanguages parses a rule YAML file and returns the set of languages it
// targets. The second return is true when the file parsed successfully but
// contains zero rules: such a file can never match anything, so callers must
// exclude it rather than treat it as "unknown language".
func ruleLanguages(path string) ([]string, bool) {
	if rules.IsCardsFile(path) {
		return cardsFileLanguages(path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		log.Debug().Err(err).Str("path", path).Msg("Failed to read rule file for language extraction")
		return nil, false
	}

	var rf ruleFile
	if err := ruleLoadDocuments.Decode(path, data, &rf); err != nil {
		log.Debug().Err(err).Str("path", path).Msg("Failed to parse rule file for language extraction")
		return nil, false
	}

	if len(rf.Rules) == 0 {
		return nil, true
	}

	seen := make(map[string]bool)
	var langs []string
	for _, r := range rf.Rules {
		for _, l := range r.Languages {
			lower := cards.Canonical(l)
			if !seen[lower] {
				seen[lower] = true
				langs = append(langs, lower)
			}
		}
	}
	return langs, false
}

// filterRulesByLanguages filters rule paths to only include rules whose YAML
// `languages:` field matches at least one of the detected languages.
// Languages compare by cards.Canonical on both sides: the detector reports
// linguist names ("c++", "typescript", "tsx") while rules and card
// directories use other ids ("cpp", "javascript"), and a spelling compared as
// written dropped that language's rules.
// If filtering would result in zero rules, returns all rules unchanged.
func filterRulesByLanguages(allRules, languages []string) []string {
	candidateRules := expandRulePaths(allRules)

	if len(languages) == 0 {
		return candidateRules
	}

	// Build lookup set from detected languages (canonical names)
	wanted := make(map[string]bool, len(languages))
	for _, lang := range languages {
		name := cards.Canonical(lang)
		wanted[name] = true
		// The cards scanner also matches the rules of the languages this one
		// shares (C++ uses C's), so their metadata must survive the filter.
		if l, ok := cards.ForName(name); ok {
			for _, shared := range l.Shares {
				wanted[shared] = true
			}
		}
	}

	filtered := make([]string, 0, len(candidateRules))
	for _, rulePath := range candidateRules {
		ruleLangs, empty := ruleLanguages(rulePath)
		if empty {
			// Zero rules in the file — it can never match anything, and if it
			// survives as the sole config, opengrep fails with exit code 7.
			continue
		}
		if len(ruleLangs) == 0 {
			// Can't determine language — include to be safe
			filtered = append(filtered, rulePath)
			continue
		}
		for _, rl := range ruleLangs {
			if wanted[rl] {
				filtered = append(filtered, rulePath)
				break
			}
		}
	}

	if len(filtered) == 0 {
		log.Warn().
			Strs("languages", languages).
			Msg("No rules matched language filter, falling back to all rules")
		return candidateRules
	}

	log.Info().
		Int("total", len(candidateRules)).
		Int("filtered", len(filtered)).
		Strs("languages", languages).
		Msg("Filtered rules by detected languages")

	return filtered
}

func prepareRulePathsForScanner(allRules, languages []string) ([]string, func(), error) {
	candidateRules := allRules
	if len(languages) > 0 {
		candidateRules = filterRulesByLanguages(allRules, languages)
	}

	return optimizeRulePathsForScanner(candidateRules)
}

func optimizeRulePathsForScanner(rulePaths []string) ([]string, func(), error) {
	if len(rulePaths) <= 1 {
		return rulePaths, func() {}, nil
	}

	allDirs := true
	for _, path := range rulePaths {
		info, err := os.Stat(path)
		if err != nil || !info.IsDir() {
			allDirs = false
			break
		}
	}
	if allDirs {
		return rulePaths, func() {}, nil
	}

	expanded := expandRulePaths(rulePaths)
	if len(expanded) <= 1 {
		return expanded, func() {}, nil
	}
	for _, path := range expanded {
		info, err := os.Stat(path)
		if err != nil || info.IsDir() {
			log.Debug().
				Err(err).
				Str("path", path).
				Msg("Skipping rule materialization because a filtered rule path is unavailable")
			return rulePaths, func() {}, nil
		}
	}

	return materializeRuleFiles(expanded)
}

func materializeRuleFiles(ruleFiles []string) ([]string, func(), error) {
	baseDir := commonRuleBaseDir(ruleFiles)
	var tempRoot string
	var err error
	if tempParent := filteredRunsParent(baseDir); tempParent != "" {
		// NewRunDir also reaps orphaned run-* dirs from prior jobs. The
		// deferred cleanup below removes this run's dir on exit, but the
		// mining worker SIGKILLs the whole process group on timeout, so
		// killed jobs never run it and leak their run-* dir into the shared
		// HOME cache.
		tempRoot, err = cache.NewRunDir(tempParent)
	} else {
		tempRoot, err = os.MkdirTemp("", "run-*")
	}
	if err != nil {
		return nil, nil, fmt.Errorf("create filtered rules temp dir: %w", err)
	}

	targetRoot := tempRoot
	if baseName := filepath.Base(baseDir); baseName != "" && baseName != "." && baseName != string(os.PathSeparator) {
		targetRoot = filepath.Join(tempRoot, baseName)
	}

	var merged mergedRules
	copied := 0
	for _, ruleFile := range ruleFiles {
		relPath, err := filepath.Rel(baseDir, ruleFile)
		if err != nil {
			removeMaterializedRules(tempRoot)
			return nil, nil, fmt.Errorf("resolve relative rule path for %s: %w", ruleFile, err)
		}

		if fileRules, ok := mergeableRules(ruleFile, relPath); ok {
			if len(fileRules) > 0 {
				log.Debug().Str("path", ruleFile).Int("mergedLine", merged.nextLine()).Msg("Merged rule file into " + mergedRulesFileName)
			}
			for _, rule := range fileRules {
				merged.add(rule)
			}
			continue
		}
		log.Debug().Str("path", ruleFile).Msg("Passing rule file to scanner unmerged")
		if err := copyRuleFile(ruleFile, filepath.Join(targetRoot, relPath)); err != nil {
			removeMaterializedRules(tempRoot)
			return nil, nil, err
		}
		copied++
	}
	if err := writeMergedRules(filepath.Join(targetRoot, mergedRulesFileName), merged.bytes()); err != nil {
		removeMaterializedRules(tempRoot)
		return nil, nil, err
	}

	log.Info().
		Int("sourceFiles", len(ruleFiles)).
		Int("mergedRules", merged.count).
		Int("unmergedFiles", copied).
		Str("path", targetRoot).
		Msg("Materialized filtered rules for scanner")

	return []string{targetRoot}, func() {
		removeMaterializedRules(tempRoot)
	}, nil
}

// mergedRulesFileName holds every mergeable filtered rule. OpenGrep loads each
// config file separately, so one merged file loads faster and with far less
// CPU than hundreds of small ones. Its content is JSON, which is YAML too:
// OpenGrep 1.29 reads 1,600 rules of JSON text in a seventh of the time it
// takes for the same rules as YAML, but only loads .yaml/.yml names from a
// config directory.
const mergedRulesFileName = "merged-rules.yaml"

// mergedRules builds the merged file: one JSON rule per line after the line
// that opens the rules list, so OpenGrep's error lines map back to a rule.
type mergedRules struct {
	buf   bytes.Buffer
	count int
}

func (m *mergedRules) nextLine() int { return m.count + 2 }

func (m *mergedRules) add(rule []byte) {
	if m.count == 0 {
		m.buf.WriteString("{\"rules\":[\n")
	} else {
		m.buf.WriteString(",\n")
	}
	m.buf.Write(rule)
	m.count++
}

func (m *mergedRules) bytes() []byte {
	if m.count == 0 {
		return []byte("{\"rules\":[]}\n")
	}
	m.buf.WriteString("\n]}\n")
	return m.buf.Bytes()
}

// mergeableRules encodes the rules of one filtered file as one JSON object
// per rule, or returns false when the file must reach the scanner verbatim:
// when it is not a plain rules file, or when some node has no JSON spelling
// that OpenGrep reads the way it reads the YAML.
//
// The scanner still receives the materialized directory, and OpenGrep
// prefixes each rule ID with its file's directory. Each merged rule's ID
// therefore carries its file's directory relative to the materialized root,
// so check_id, the cleaned rule ID and the separation between equal IDs from
// different directories stay what they were with one file per rule file.
func mergeableRules(path, relPath string) ([][]byte, bool) {
	if !rulejson.LoadsAsPlainRuleFile(relPath) {
		return nil, false
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, false
	}
	prefix := ""
	if dir := filepath.Dir(relPath); dir != "." {
		prefix = strings.ReplaceAll(filepath.ToSlash(dir), "/", ".") + "."
	}
	return rulejson.EncodeYAMLRules(data, prefix)
}

func writeMergedRules(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return fmt.Errorf("create merged rules directory: %w", err)
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("create merged rules file: %w", err)
	}
	_, err = file.Write(data)
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return fmt.Errorf("write merged rules file: %w", err)
	}
	return nil
}

// removeMaterializedRules deletes a materialized rules directory, logging a
// warning if cleanup fails rather than propagating the error.
func removeMaterializedRules(tempRoot string) {
	if err := os.RemoveAll(tempRoot); err != nil {
		log.Warn().Err(err).Str("path", tempRoot).Msg("Failed to clean up materialized filtered rules")
	}
}

func copyRuleFile(srcPath, destPath string) (err error) {
	if mkErr := os.MkdirAll(filepath.Dir(destPath), 0o750); mkErr != nil {
		return fmt.Errorf("create filtered rule directory for %s: %w", destPath, mkErr)
	}

	srcFile, err := os.Open(srcPath)
	if err != nil {
		return fmt.Errorf("open source rule file %s: %w", srcPath, err)
	}
	defer func() {
		if closeErr := srcFile.Close(); closeErr != nil && err == nil {
			err = fmt.Errorf("close source rule file %s: %w", srcPath, closeErr)
		}
	}()

	destFile, err := os.Create(destPath)
	if err != nil {
		return fmt.Errorf("create filtered rule file %s: %w", destPath, err)
	}
	defer func() {
		if closeErr := destFile.Close(); closeErr != nil && err == nil {
			err = fmt.Errorf("close filtered rule file %s: %w", destPath, closeErr)
		}
	}()

	if _, copyErr := io.Copy(destFile, srcFile); copyErr != nil {
		return fmt.Errorf("copy filtered rule file %s: %w", srcPath, copyErr)
	}

	return nil
}

func commonRuleBaseDir(paths []string) string {
	if len(paths) == 0 {
		return ""
	}

	baseDir := filepath.Dir(paths[0])
	for _, path := range paths[1:] {
		baseDir = commonPathPrefix(baseDir, filepath.Dir(path))
	}
	if baseDir == "" {
		return string(os.PathSeparator)
	}
	return baseDir
}

func commonPathPrefix(left, right string) string {
	left = filepath.Clean(left)
	right = filepath.Clean(right)

	if left == right {
		return left
	}

	leftParts := strings.Split(filepath.Clean(left), string(os.PathSeparator))
	rightParts := strings.Split(filepath.Clean(right), string(os.PathSeparator))

	size := min(len(leftParts), len(rightParts))
	common := make([]string, 0, size)
	for i := 0; i < size; i++ {
		if leftParts[i] != rightParts[i] {
			break
		}
		common = append(common, leftParts[i])
	}

	if len(common) == 0 {
		if filepath.VolumeName(left) != "" {
			return filepath.VolumeName(left) + string(os.PathSeparator)
		}
		return string(os.PathSeparator)
	}

	if common[0] == "" {
		return string(os.PathSeparator) + filepath.Join(common[1:]...)
	}

	return filepath.Join(common...)
}

// filteredRunsParent returns where the filtered copy of rules under path is
// materialized: the runs directory of the cached ruleset version that holds
// path (cache.RunsDir), or "" when path is not in the ruleset cache. A path
// already inside a runs directory (a leased ruleset decrypted for this run)
// maps to that same runs directory.
func filteredRunsParent(path string) string {
	rulesetsDir, err := config.GetRulesetsDir()
	if err != nil {
		return ""
	}

	absPath := path
	if resolved, err := filepath.Abs(path); err == nil {
		absPath = resolved
	}

	rel, err := filepath.Rel(rulesetsDir, absPath)
	if err != nil || strings.HasPrefix(rel, "..") {
		return ""
	}

	parts := strings.Split(filepath.ToSlash(rel), "/")
	if len(parts) < 2 {
		return ""
	}
	if parts[1] == config.FilteredRulesDirName {
		if len(parts) < 3 {
			return ""
		}
		return cache.RunsDir(rulesetsDir, parts[0], parts[2])
	}
	return cache.RunsDir(rulesetsDir, parts[0], parts[1])
}

func expandRulePaths(paths []string) []string {
	expanded := make([]string, 0, len(paths))
	for _, path := range paths {
		info, err := os.Stat(path)
		if err != nil {
			expanded = append(expanded, path)
			continue
		}
		if !info.IsDir() {
			expanded = append(expanded, path)
			continue
		}

		dirRules := collectRuleFiles(path)
		if len(dirRules) == 0 {
			expanded = append(expanded, path)
			continue
		}
		expanded = append(expanded, dirRules...)
	}
	return expanded
}

func collectRuleFiles(root string) []string {
	var files []string
	if err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			// Never descend into the materialized-rules dir: it lives inside
			// the ruleset tree we're walking, so ingesting it would re-copy
			// prior runs' output and the cache would grow geometrically.
			if d.Name() == config.FilteredRulesDirName {
				return filepath.SkipDir
			}
			// A ruleset release keeps the cards detector's cards in cards/
			// beside semgrep-rules/. They are not OpenGrep rules.
			if path == filepath.Join(root, config.RulesetCardsDirName) {
				return filepath.SkipDir
			}
			return nil
		}
		ext := strings.ToLower(filepath.Ext(path))
		if ext == ".yaml" || ext == ".yml" {
			files = append(files, path)
		}
		return nil
	}); err != nil {
		log.Debug().Err(err).Str("root", root).Msg("Failed to walk rule directory")
	}
	if len(files) == 0 {
		// A ruleset of v3 card files only: its card files are its rules.
		return rules.CardFilesUnder(root)
	}
	sort.Strings(files)
	return files
}

// cardsFileLanguages is ruleLanguages of a v3 card file: the language of its
// directory (cards/<language>/), which every rule of the file targets.
func cardsFileLanguages(path string) ([]string, bool) {
	found, err := rules.ReadCardsRulesFile(path)
	if errors.Is(err, rules.ErrNotV3Cards) {
		// An earlier card file: its rules are in a rule YAML beside it, so it
		// carries none, and kept it would widen the filtered files' common
		// directory (the rule ids' prefix) to cards/.
		return nil, true
	}
	if err != nil {
		log.Debug().Err(err).Str("path", path).Msg("Failed to read card file for language extraction")
		return nil, false
	}
	if len(found) == 0 {
		return nil, true
	}
	if language := config.CardsLanguage(path); language != "" {
		return []string{cards.Canonical(language)}, false
	}
	return nil, false
}
