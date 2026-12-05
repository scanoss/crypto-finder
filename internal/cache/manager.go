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

// Package cache manages the local cache of downloaded rulesets.
package cache

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/gofrs/flock"
	"github.com/rs/zerolog/log"

	api "github.com/scanoss/crypto-finder/internal/api"
	"github.com/scanoss/crypto-finder/internal/config"
	cfversion "github.com/scanoss/crypto-finder/internal/version"
)

const (
	metadataFileName = ".cache-meta.json"
	tempSuffix       = ".tmp"
	lockSuffix       = ".lock"
)

// Manager manages the local cache of downloaded rulesets.
type Manager struct {
	apiClient        *api.Client
	cacheDir         string
	noCache          bool
	strictMode       bool
	maxStaleCacheAge time.Duration

	// runningVersion is this crypto-finder's version, compared with a
	// ruleset's min_crypto_finder; cfversion.Version unless a test sets it.
	runningVersion string
	// warnedMin holds the rulesets already warned to need a newer
	// crypto-finder, so the warning shows once per run.
	warnedMin sync.Map
}

// NewManager creates a new cache manager.
func NewManager(apiClient *api.Client) (*Manager, error) {
	cacheDir, err := config.GetRulesetsDir()
	if err != nil {
		return nil, fmt.Errorf("failed to get cache directory: %w", err)
	}

	return &Manager{
		apiClient:        apiClient,
		cacheDir:         cacheDir,
		noCache:          false,
		strictMode:       false,
		maxStaleCacheAge: config.DefaultMaxStaleCacheAge,
		runningVersion:   cfversion.Version,
	}, nil
}

// SetNoCache enables or disables cache bypass mode.
// When enabled, the manager will always download fresh rulesets and update the cache,
// ignoring any existing cached rulesets.
func (m *Manager) SetNoCache(enabled bool) {
	m.noCache = enabled
}

// SetStrictMode enables or disables strict mode.
// When enabled, the manager will fail if cache is expired and API is unreachable,
// instead of falling back to stale cache.
func (m *Manager) SetStrictMode(enabled bool) {
	m.strictMode = enabled
}

// SetMaxStaleCacheAge sets the maximum age for stale cache fallback.
// If the cached rules are older than this duration, they will not be used as fallback.
func (m *Manager) SetMaxStaleCacheAge(maxAge time.Duration) {
	m.maxStaleCacheAge = maxAge
}

// GetRulesetPath returns the path to a cached ruleset (bundle.enc,
// lease.json and .cache-meta.json; OpenLeased decrypts it for a run).
// If the ruleset is not cached or expired, it downloads it first.
// If noCache is enabled, it always downloads a fresh copy and updates the cache.
func (m *Manager) GetRulesetPath(ctx context.Context, name, version string) (string, error) {
	path, err := m.getRulesetPath(ctx, name, version)
	if err == nil {
		m.warnIfNewerNeeded(path, name)
	}
	return path, err
}

func (m *Manager) getRulesetPath(ctx context.Context, name, version string) (string, error) {
	rulesetPath := m.getRulesetCachePath(name, version)
	metadataPath := filepath.Join(rulesetPath, metadataFileName)

	if olderCacheFormat(rulesetPath) {
		log.Warn().
			Str("ruleset", name).
			Str("version", version).
			Str("path", rulesetPath).
			Msg("Ignoring a ruleset cached by an older crypto-finder; downloading it again")
	}

	if m.noCache {
		log.Info().
			Str("ruleset", name).
			Str("version", version).
			Msg("Cache bypass enabled, forcing fresh download")
	} else {
		cached, err := m.useCached(ctx, name, version, rulesetPath, metadataPath)
		if err != nil {
			return "", err
		}
		if cached {
			return rulesetPath, nil
		}
	}

	// Cache is invalid, doesn't exist, or noCache is enabled - download and cache the ruleset
	log.Info().
		Str("ruleset", name).
		Str("version", version).
		Msg("Downloading ruleset")

	if err := m.downloadAndCache(ctx, name, version, rulesetPath); err != nil {
		return m.fallbackAfterDownloadError(rulesetPath, metadataPath, name, version, err)
	}

	return rulesetPath, nil
}

// useCached reports whether the cached ruleset can be used without a
// download: it is valid, or the API confirms it is the current release. It
// fails when the API refused the key on the release check (see
// refusedByAPI).
func (m *Manager) useCached(ctx context.Context, name, version, rulesetPath, metadataPath string) (bool, error) {
	if !m.isCacheValid(rulesetPath, metadataPath) {
		return m.confirmCurrentRelease(ctx, name, version, rulesetPath, metadataPath)
	}
	log.Debug().
		Str("ruleset", name).
		Str("version", version).
		Str("path", rulesetPath).
		Msg("Using cached ruleset")
	if err := m.updateLastAccessed(metadataPath); err != nil {
		log.Warn().Err(err).Msg("Failed to update last accessed time")
	}
	return true, nil
}

// fallbackAfterDownloadError uses the stale cache when a download failed,
// unless strict mode is on, the API answered that this client must be
// upgraded (api.ErrUpgradeRequired) or the API refused the key (401/403,
// see refusedByAPI); both answers are final. An expired lease is reported
// instead of the download error alone, since it is why no cached copy can
// be used.
func (m *Manager) fallbackAfterDownloadError(rulesetPath, metadataPath, name, version string, downloadErr error) (string, error) {
	if errors.Is(downloadErr, api.ErrUpgradeRequired) || refusedByAPI(downloadErr) {
		return "", fmt.Errorf("failed to download ruleset: %w", downloadErr)
	}
	if !m.strictMode {
		stalePath, staleErr := m.tryStaleCache(rulesetPath, metadataPath, name, version)
		if staleErr == nil {
			return stalePath, nil
		}
		var expired *ExpiredLeaseError
		if errors.As(staleErr, &expired) {
			return "", fmt.Errorf("%w (download failed: %w)", staleErr, downloadErr)
		}
		// Stale cache fallback also failed, log why and return original error
		log.Debug().Err(staleErr).Msg("Stale cache fallback unavailable")
	}
	return "", fmt.Errorf("failed to download ruleset: %w", downloadErr)
}

// refusedByAPI reports an API answer that the key is invalid, revoked or
// not allowed the ruleset (HTTP 401 or 403). A refused key must not keep
// scanning with a ruleset it once downloaded, so such an answer is final:
// the cached copy is not opened, whatever its age.
func refusedByAPI(err error) bool {
	return errors.Is(err, api.ErrUnauthorized) || errors.Is(err, api.ErrForbidden)
}

// getRulesetCachePath returns the cache path for a specific ruleset.
func (m *Manager) getRulesetCachePath(name, version string) string {
	return filepath.Join(m.cacheDir, name, version)
}

// acquireLock acquires an exclusive file lock for the given ruleset path.
// Returns the lock which must be released via releaseLock.
// This prevents race conditions when multiple processes try to update the same cache.
func (m *Manager) acquireLock(rulesetPath string) (*flock.Flock, error) {
	lockPath := rulesetPath + lockSuffix

	if err := os.MkdirAll(filepath.Dir(lockPath), 0o750); err != nil {
		return nil, fmt.Errorf("failed to create lock directory: %w", err)
	}

	lock := flock.New(lockPath)
	if err := lock.Lock(); err != nil {
		return nil, fmt.Errorf("failed to acquire lock: %w", err)
	}

	return lock, nil
}

// releaseLock releases the file lock.
func (m *Manager) releaseLock(lock *flock.Flock) {
	if lock == nil {
		return
	}
	if err := lock.Unlock(); err != nil {
		log.Warn().
			Err(err).
			Str("path", lock.Path()).
			Msg("Failed to unlock cache lock file")
	}
}

// isCacheValid checks if the cached ruleset is valid: its files exist, and
// neither its lease nor its TTL has expired.
func (m *Manager) isCacheValid(rulesetPath, metadataPath string) bool {
	if err := leasedCacheUsable(rulesetPath); err != nil {
		log.Debug().Err(err).Msg("No usable cached ruleset")
		return false
	}

	// Check if metadata exists
	metadata, err := LoadMetadata(metadataPath)
	if err != nil {
		log.Debug().Err(err).Msg("Failed to load cache metadata")
		return false
	}

	if metadata.LeaseExpired() {
		log.Debug().
			Str("ruleset", metadata.RulesetName).
			Time("expires_at", metadata.ExpiresAt).
			Msg("Cached ruleset lease expired")
		return false
	}

	// Check if cache has expired
	if metadata.IsExpired() {
		log.Debug().
			Str("ruleset", metadata.RulesetName).
			Str("version", metadata.Version).
			Time("downloaded_at", metadata.DownloadedAt).
			Msg("Cache expired")
		return false
	}

	return true
}

// updateLastAccessed updates the last accessed timestamp in the metadata.
func (m *Manager) updateLastAccessed(metadataPath string) error {
	metadata, err := LoadMetadata(metadataPath)
	if err != nil {
		return err
	}

	metadata.UpdateLastAccessed()
	return metadata.Save(metadataPath)
}

// downloadAndCache downloads a ruleset and caches it.
// Uses file locking to prevent race conditions when multiple processes try to
// update the same cache simultaneously.
func (m *Manager) downloadAndCache(ctx context.Context, name, version, targetPath string) error {
	// Acquire exclusive lock to prevent race conditions
	lockFile, err := m.acquireLock(targetPath)
	if err != nil {
		return fmt.Errorf("failed to acquire cache lock: %w", err)
	}
	defer m.releaseLock(lockFile)

	// Re-check if cache is valid after acquiring lock - another process may have
	// updated it while we were waiting for the lock. --no-cache always
	// downloads.
	metadataPath := filepath.Join(targetPath, metadataFileName)
	if !m.noCache && m.isCacheValid(targetPath, metadataPath) {
		log.Debug().
			Str("ruleset", name).
			Str("version", version).
			Msg("Cache was updated by another process while waiting for lock")
		return nil
	}

	// Download tarball and manifest
	tarball, manifest, err := m.apiClient.DownloadRuleset(ctx, name, version)
	if err != nil {
		return err
	}

	// Verify checksum
	if err := VerifyChecksum(tarball, manifest.ChecksumSHA256); err != nil {
		log.Error().
			Err(err).
			Str("ruleset", name).
			Str("version", version).
			Msg("Checksum verification failed")
		return fmt.Errorf("%w: %s", api.ErrInvalidChecksum, err.Error())
	}

	log.Debug().
		Str("ruleset", name).
		Str("version", version).
		Str("checksum", manifest.ChecksumSHA256).
		Msg("Checksum verified successfully")

	if err := m.persistLeasedRuleset(name, version, targetPath, tarball, manifest); err != nil {
		return err
	}

	log.Info().
		Str("ruleset", name).
		Str("version", version).
		Str("path", targetPath).
		Msg("Ruleset cached successfully")

	return nil
}

func (m *Manager) replaceCachedRuleset(targetPath, tempPath string) error {
	if _, err := os.Stat(targetPath); err == nil {
		if err := os.RemoveAll(targetPath); err != nil {
			log.Warn().
				Err(err).
				Str("path", targetPath).
				Msg("Failed to remove old cache")
		}
	}

	if err := os.Rename(tempPath, targetPath); err != nil {
		return fmt.Errorf("failed to move cache to final location: %w", err)
	}

	return nil
}

func (m *Manager) cleanupTempPath(tempPath, name, version string) {
	if err := os.RemoveAll(tempPath); err != nil {
		log.Error().
			Err(err).
			Str("ruleset", name).
			Str("version", version).
			Msg("Failed to clean up temporary directory")
	}
}

// extractTarball extracts a .tar.gz tarball to the specified directory.
//
//nolint:gocognit,gocyclo // Ignore complexity
func (m *Manager) extractTarball(tarball []byte, targetDir string) error {
	// Create target directory
	if err := os.MkdirAll(targetDir, 0o750); err != nil {
		return fmt.Errorf("failed to create target directory: %w", err)
	}

	// Create gzip reader
	gzr, err := gzip.NewReader(newBytesReader(tarball))
	if err != nil {
		return fmt.Errorf("failed to create gzip reader: %w", err)
	}
	defer func() {
		if err := gzr.Close(); err != nil {
			log.Warn().Err(err).Msg("Failed to close gzip reader")
		}
	}()

	// Create tar reader
	tr := tar.NewReader(gzr)

	// Extract all files
	for {
		header, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("failed to read tar header: %w", err)
		}

		// Clean the path to prevent directory traversal
		cleanName := filepath.Clean(header.Name)
		if !filepath.IsLocal(cleanName) {
			log.Warn().
				Str("file", header.Name).
				Msg("Skipping file with invalid path")
			continue
		}

		// Skip macOS metadata files
		baseName := filepath.Base(cleanName)
		if strings.HasPrefix(baseName, "._") || baseName == ".DS_Store" {
			log.Debug().
				Str("file", header.Name).
				Msg("Skipping macOS metadata file")
			continue
		}

		target := filepath.Join(targetDir, cleanName)

		switch header.Typeflag {
		case tar.TypeDir:
			// #nosec G115 -- Safe conversion: header.Mode & 0o777 max value is 511, well within uint32 range
			mode := os.FileMode(uint32(header.Mode & 0o777))
			if err := os.MkdirAll(target, mode); err != nil {
				return fmt.Errorf("failed to create directory %s: %w", target, err)
			}

		case tar.TypeReg:
			if err := os.MkdirAll(filepath.Dir(target), 0o750); err != nil {
				return fmt.Errorf("failed to create parent directory for %s: %w", target, err)
			}

			outFile, err := os.Create(target)
			if err != nil {
				return fmt.Errorf("failed to create file %s: %w", target, err)
			}

			// Limit file size to prevent decompression bomb attacks (100MB per file)
			const maxFileSize = 100 * 1024 * 1024 // 100MB
			limitedReader := io.LimitReader(tr, maxFileSize)

			if _, err := io.Copy(outFile, limitedReader); err != nil {
				if closeErr := outFile.Close(); closeErr != nil {
					log.Warn().Err(closeErr).Str("file", target).Msg("Failed to close file after write error")
				}
				return fmt.Errorf("failed to write file %s: %w", target, err)
			}

			if err := outFile.Close(); err != nil {
				return fmt.Errorf("failed to close file %s: %w", target, err)
			}

			// #nosec G115 -- Safe conversion: header.Mode & 0o777 max value is 511, well within uint32 range
			mode := os.FileMode(uint32(header.Mode & 0o777))
			if err := os.Chmod(target, mode); err != nil {
				log.Warn().
					Err(err).
					Str("file", target).
					Msg("Failed to set file permissions")
			}
		}
	}

	return nil
}

// getTTL returns the appropriate TTL for a version
// "latest" gets 24 hours, pinned versions get 7 days.
func (m *Manager) getTTL(version string) time.Duration {
	if version == "latest" {
		return config.DefaultLatestCacheTTL
	}
	return config.DefaultCacheTTL
}

// tryStaleCache attempts to use stale (expired) cache as a fallback when API is unreachable.
// Returns the cached ruleset path if valid stale cache exists and is within max age limit.
// Returns an error if no stale cache exists, cache is too old, or validation fails.
func (m *Manager) tryStaleCache(rulesetPath, metadataPath, name, version string) (string, error) {
	if err := leasedCacheUsable(rulesetPath); err != nil {
		return "", fmt.Errorf("no usable cached ruleset: %w", err)
	}

	// Load metadata
	metadata, err := LoadMetadata(metadataPath)
	if err != nil {
		return "", fmt.Errorf("failed to load cache metadata: %w", err)
	}

	// A leased ruleset is never used past its lease
	if metadata.LeaseExpired() {
		return "", &ExpiredLeaseError{Name: name, Version: version, ExpiresAt: metadata.ExpiresAt}
	}

	// Check if cache is too stale
	if metadata.IsTooStale(m.maxStaleCacheAge) {
		cacheAge := metadata.Age()
		return "", fmt.Errorf("cached ruleset is too old (age: %s, max: %s)",
			cacheAge.Round(time.Hour),
			m.maxStaleCacheAge.Round(time.Hour))
	}

	// Cache is usable, log warning and return
	cacheAge := metadata.Age()
	log.Warn().
		Str("ruleset", name).
		Str("version", version).
		Str("age", humanAge(cacheAge)).
		Str("cached_at", metadata.DownloadedAt.UTC().Format(time.RFC3339)).
		Msg("Failed to download remote rules. Using stale cache")

	// Update last accessed time
	if err := m.updateLastAccessed(metadataPath); err != nil {
		log.Warn().Err(err).Msg("Failed to update last accessed time")
	}

	return rulesetPath, nil
}

// humanAge renders a cache age in whole days and hours ("2d 3h", "5h"),
// rounded to the hour, for log lines read by people.
func humanAge(d time.Duration) string {
	hours := int(d.Round(time.Hour) / time.Hour)
	if hours < 24 {
		return fmt.Sprintf("%dh", hours)
	}
	return fmt.Sprintf("%dd %dh", hours/24, hours%24)
}

// newBytesReader creates an io.Reader from a byte slice.
func newBytesReader(data []byte) io.Reader {
	return &bytesReader{data: data, pos: 0}
}

type bytesReader struct {
	data []byte
	pos  int
}

func (r *bytesReader) Read(p []byte) (int, error) {
	if r.pos >= len(r.data) {
		return 0, io.EOF
	}
	n := copy(p, r.data[r.pos:])
	r.pos += n
	return n, nil
}
