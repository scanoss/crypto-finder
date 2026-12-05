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

package cache

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/rs/zerolog/log"

	api "github.com/scanoss/crypto-finder/internal/api"
	"github.com/scanoss/crypto-finder/internal/config"
	"github.com/scanoss/crypto-finder/internal/ruleset"
	"github.com/scanoss/crypto-finder/internal/utils"
)

// A remote ruleset is cached as the encrypted bundle and its lease; its rule
// files exist only in a per-run directory (OpenLeased) while a scan runs.
const (
	bundleFileName = "bundle.enc"
	leaseFileName  = "lease.json"

	// leaseRefreshWindow is how close to expiry a lease is renewed even when
	// the release has not changed.
	leaseRefreshWindow = 7 * 24 * time.Hour

	latestVersion = "latest"
)

// ReadLease returns the lease stored beside a leased ruleset, without
// verifying it.
func ReadLease(rulesetPath string) (ruleset.Lease, error) {
	data, err := os.ReadFile(filepath.Join(rulesetPath, leaseFileName))
	if err != nil {
		return ruleset.Lease{}, fmt.Errorf("cache: read lease: %w", err)
	}
	l, err := ruleset.DecodeUnverified(data)
	if err != nil {
		return ruleset.Lease{}, fmt.Errorf("cache: %w", err)
	}
	return l, nil
}

// ExpiredLeaseError explains an expired lease and how to get rules again.
type ExpiredLeaseError struct {
	Name, Version string
	ExpiresAt     time.Time
}

func (e *ExpiredLeaseError) Error() string {
	return fmt.Sprintf("cache: the lease of ruleset %s@%s expired on %s; refresh it by running online with a valid API key, or scan with --rules-dir",
		e.Name, e.Version, e.ExpiresAt.UTC().Format(time.RFC3339))
}

// Unwrap lets errors.Is match ruleset.ErrExpired.
func (e *ExpiredLeaseError) Unwrap() error { return ruleset.ErrExpired }

// verifyLease checks the lease signature against the trusted keys, its
// expiry, that it names the requested ruleset, and that it vouches for
// exactly the bundle bytes (bundle_sha256).
func verifyLease(name, version string, leaseJSON, bundle []byte) (ruleset.Lease, error) {
	verifier, err := ruleset.NewVerifier()
	if err != nil {
		return ruleset.Lease{}, err
	}
	l, err := verifier.Parse(leaseJSON)
	if err != nil {
		return ruleset.Lease{}, fmt.Errorf("cache: verify lease of %s@%s: %w", name, version, err)
	}
	if l.Name != name || (version != latestVersion && l.Version != version) {
		return ruleset.Lease{}, fmt.Errorf("cache: lease is for %s@%s, not %s@%s", l.Name, l.Version, name, version)
	}
	if !time.Now().Before(l.ExpiresAt) {
		return ruleset.Lease{}, &ExpiredLeaseError{Name: name, Version: version, ExpiresAt: l.ExpiresAt}
	}
	if err := verifier.Check(l, bundle); err != nil {
		return ruleset.Lease{}, fmt.Errorf("cache: verify bundle of %s@%s: %w", name, version, err)
	}
	return l, nil
}

// persistLeasedRuleset verifies a downloaded leased bundle and stores it
// encrypted with its lease.
func (m *Manager) persistLeasedRuleset(name, version, targetPath string, bundle []byte, manifest *api.Manifest) error {
	l, err := verifyLease(name, version, manifest.Lease, bundle)
	if err != nil {
		return err
	}
	return m.storeLeased(name, targetPath, bundle, manifest.Lease, l, int64(m.getTTL(version).Seconds()), manifest.MinCryptoFinder)
}

// storeLeased writes bundle.enc, lease.json and .cache-meta.json to
// targetPath, replacing what was there. minCryptoFinder is the release's
// min_crypto_finder, empty when the API named none.
func (m *Manager) storeLeased(name, targetPath string, bundle, leaseJSON []byte, l ruleset.Lease, ttlSeconds int64, minCryptoFinder string) error {
	sealed, err := ruleset.Seal(m.apiKey(), name, bundle)
	if err != nil {
		return fmt.Errorf("cache: encrypt ruleset %s: %w", name, err)
	}
	tempPath := targetPath + tempSuffix
	if err := os.RemoveAll(tempPath); err != nil {
		return fmt.Errorf("cache: clear %s: %w", tempPath, err)
	}
	if err := os.MkdirAll(tempPath, 0o750); err != nil {
		return fmt.Errorf("cache: create %s: %w", tempPath, err)
	}
	// The checksum recorded is the release payload's, the one the report
	// carries: the same for every tenant, unlike the personalised bundle's.
	metadata := NewMetadata(name, l.Version, l.PayloadSHA, ttlSeconds)
	metadata.ExpiresAt = l.ExpiresAt
	metadata.MinCryptoFinder = minCryptoFinder
	metadata.Languages = recordLanguages(name, l.Version, func() ([]string, error) { return bundleLanguages(bundle) })
	err = os.WriteFile(filepath.Join(tempPath, bundleFileName), sealed, 0o600)
	if err == nil {
		err = os.WriteFile(filepath.Join(tempPath, leaseFileName), leaseJSON, 0o600)
	}
	if err == nil {
		err = metadata.Save(filepath.Join(tempPath, metadataFileName))
	}
	if err == nil {
		err = m.replaceCachedRuleset(targetPath, tempPath)
	}
	if err != nil {
		m.cleanupTempPath(tempPath, name, l.Version)
		return fmt.Errorf("cache: store leased ruleset %s@%s: %w", name, l.Version, err)
	}
	return nil
}

func (m *Manager) apiKey() string {
	if m.apiClient == nil {
		return ""
	}
	return m.apiClient.APIKey()
}

// leasedCacheUsable reports whether a cache directory holds a ruleset's
// files: bundle.enc, lease.json and .cache-meta.json.
func leasedCacheUsable(rulesetPath string) error {
	for _, name := range []string{bundleFileName, leaseFileName, metadataFileName} {
		if _, err := os.Stat(filepath.Join(rulesetPath, name)); err != nil {
			return fmt.Errorf("cache: ruleset is missing %s: %w", name, err)
		}
	}
	return nil
}

// olderCacheFormat reports whether rulesetPath holds a ruleset cached by an
// older crypto-finder: plain rule files with cache metadata and no
// encrypted bundle. Such a cache is never used; the next download replaces
// it.
func olderCacheFormat(rulesetPath string) bool {
	if _, err := os.Stat(filepath.Join(rulesetPath, metadataFileName)); err != nil {
		return false
	}
	_, err := os.Stat(filepath.Join(rulesetPath, bundleFileName))
	return errors.Is(err, os.ErrNotExist)
}

// confirmCurrentRelease handles an expired TTL of a cached ruleset without a
// download: when the API reports the same release as the cached lease and
// the lease does not expire within leaseRefreshWindow, it records the check
// and returns true. A refused key (401/403) is returned as an error, so the
// cache is neither used nor downloaded again; any other outcome (another API
// error included) returns false so the caller downloads.
func (m *Manager) confirmCurrentRelease(ctx context.Context, name, version, rulesetPath, metadataPath string) (bool, error) {
	metadata, l, ok := m.leaseToConfirm(rulesetPath, metadataPath)
	if !ok {
		return false, nil
	}
	release, err := m.apiClient.GetRelease(ctx, name, version)
	if refusedByAPI(err) {
		return false, fmt.Errorf("cache: check ruleset %s@%s: %w", name, version, err)
	}
	if err != nil {
		log.Debug().Err(err).Str("ruleset", name).Str("version", version).Msg("Ruleset release check failed")
		return false, nil
	}
	if release.Version != l.Version || release.PayloadSHA != l.PayloadSHA {
		log.Info().Str("ruleset", name).Str("cached", l.Version).Str("current", release.Version).Msg("A new ruleset release is available")
		return false, nil
	}
	metadata.CheckedAt = time.Now()
	if err := metadata.Save(metadataPath); err != nil {
		log.Warn().Err(err).Msg("Failed to record the ruleset release check")
		return false, nil
	}
	log.Debug().Str("ruleset", name).Str("version", l.Version).Msg("Cached ruleset is the current release")
	return true, nil
}

// leaseToConfirm returns the metadata and lease of a cached ruleset whose
// release the API can confirm: one that is complete and whose lease does
// not expire within leaseRefreshWindow. ok is false otherwise.
func (m *Manager) leaseToConfirm(rulesetPath, metadataPath string) (metadata *Metadata, l ruleset.Lease, ok bool) {
	if m.apiClient == nil || leasedCacheUsable(rulesetPath) != nil {
		return nil, ruleset.Lease{}, false
	}
	metadata, err := LoadMetadata(metadataPath)
	if err != nil || time.Until(metadata.ExpiresAt) < leaseRefreshWindow {
		return nil, ruleset.Lease{}, false
	}
	l, err = ReadLease(rulesetPath)
	if err != nil {
		return nil, ruleset.Lease{}, false
	}
	return metadata, l, true
}

// OpenLeased decrypts the cached ruleset name@version, verifies its
// lease again and extracts it into a new per-run directory beside the
// filtered rule copies. It returns that directory and a func that removes
// it; the caller must call it when the run ends. Run directories left by a
// killed process are pruned by later runs.
func (m *Manager) OpenLeased(name, version string) (string, func(), error) {
	rulesetPath := m.getRulesetCachePath(name, version)
	lock, err := m.acquireLock(rulesetPath)
	if err != nil {
		return "", nil, fmt.Errorf("cache: %w", err)
	}
	leaseJSON, err := os.ReadFile(filepath.Join(rulesetPath, leaseFileName))
	var sealed []byte
	if err == nil {
		sealed, err = os.ReadFile(filepath.Join(rulesetPath, bundleFileName))
	}
	m.releaseLock(lock)
	if err != nil {
		return "", nil, fmt.Errorf("cache: read leased ruleset %s@%s: %w", name, version, err)
	}

	bundle, err := ruleset.Open(m.apiKey(), name, sealed)
	if err != nil {
		return "", nil, fmt.Errorf("cache: decrypt ruleset %s@%s (it opens only with the API key it was downloaded with; use --no-cache to download it again): %w", name, version, err)
	}
	if _, err := verifyLease(name, version, leaseJSON, bundle); err != nil {
		return "", nil, err
	}

	runDir, err := NewRunDir(RunsDir(m.cacheDir, name, version))
	if err != nil {
		return "", nil, err
	}
	cleanup := func() {
		if err := os.RemoveAll(runDir); err != nil {
			log.Warn().Err(err).Str("path", runDir).Msg("Failed to remove the per-run ruleset directory")
		}
	}
	if err := m.extractTarball(bundle, runDir); err != nil {
		cleanup()
		return "", nil, fmt.Errorf("cache: extract ruleset %s@%s: %w", name, version, err)
	}
	if err := utils.ValidateRuleDirNotEmpty(runDir); err != nil {
		cleanup()
		return "", nil, fmt.Errorf("cache: ruleset %s@%s: %w", name, version, err)
	}
	return runDir, cleanup, nil
}

// RunsDir is the parent of the per-run directories of ruleset name@version:
// the decrypted copies of the ruleset and the language-filtered copies.
func RunsDir(rulesetsDir, name, version string) string {
	return filepath.Join(rulesetsDir, name, config.FilteredRulesDirName, version)
}

// runDirTTL is how old a run-* directory must be before PruneStaleRuns
// reclaims it. It must comfortably exceed the longest scan a concurrent
// process could still be running against its own run-* dir, so a live one is
// never deleted. Scans are bounded by the caller's --timeout (the mining
// worker uses 30m); 2h leaves a wide margin while still reclaiming disk from
// SIGKILLed jobs within the same day.
const runDirTTL = 2 * time.Hour

// NewRunDir prunes stale run-* directories under parent and creates a new one.
func NewRunDir(parent string) (string, error) {
	if err := os.MkdirAll(parent, 0o750); err != nil {
		return "", fmt.Errorf("cache: create run directory parent: %w", err)
	}
	PruneStaleRuns(parent)
	dir, err := os.MkdirTemp(parent, "run-*")
	if err != nil {
		return "", fmt.Errorf("cache: create run directory: %w", err)
	}
	return dir, nil
}

// PruneStaleRuns removes run-* directories under parent left by runs that
// never cleaned up (for example a job SIGKILLed on timeout). Only dirs whose
// mtime is older than runDirTTL are removed. Best effort: errors are ignored.
func PruneStaleRuns(parent string) {
	entries, err := os.ReadDir(parent)
	if err != nil {
		return
	}
	cutoff := time.Now().Add(-runDirTTL)
	for _, entry := range entries {
		if !entry.IsDir() || !strings.HasPrefix(entry.Name(), "run-") {
			continue
		}
		info, err := entry.Info()
		if err != nil || info.ModTime().After(cutoff) {
			continue
		}
		stale := filepath.Join(parent, entry.Name())
		if rmErr := os.RemoveAll(stale); rmErr != nil {
			log.Debug().Err(rmErr).Str("path", stale).Msg("Failed to prune stale run directory")
		}
	}
}
