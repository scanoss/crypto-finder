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
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// Metadata represents the .cache-meta.json file stored with each cached ruleset.
type Metadata struct {
	RulesetName    string    `json:"ruleset_name"`
	Version        string    `json:"version"`
	DownloadedAt   time.Time `json:"downloaded_at"`
	LastAccessed   time.Time `json:"last_accessed"`
	ChecksumSHA256 string    `json:"checksum_sha256"`
	TTLSeconds     int64     `json:"ttl_seconds"`

	// ExpiresAt is the expiry of the lease stored beside the ruleset.
	ExpiresAt time.Time `json:"expires_at,omitzero"`

	// CheckedAt is when the API last confirmed that the cached release is
	// still the current one; the TTL then runs from it instead of from
	// DownloadedAt.
	CheckedAt time.Time `json:"checked_at,omitzero"`

	// Languages are the languages the ruleset's rules cover, recorded when
	// it is stored: each rule's languages lowercased and trimmed ("generic"
	// for a rule that names none), deduplicated and sorted. The ruleset is
	// stored encrypted, so this is the only way to learn them without
	// decrypting it.
	Languages []string `json:"languages,omitempty"`

	// MinCryptoFinder is the oldest crypto-finder that reads every card of
	// the ruleset, as the API reported it with the download; empty when it
	// named none.
	MinCryptoFinder string `json:"min_crypto_finder,omitempty"`
}

// freshSince is when the cache was last known to be current.
func (m *Metadata) freshSince() time.Time {
	if m.CheckedAt.After(m.DownloadedAt) {
		return m.CheckedAt
	}
	return m.DownloadedAt
}

// IsExpired checks if the cache has expired based on TTL.
func (m *Metadata) IsExpired() bool {
	expiryTime := m.freshSince().Add(time.Duration(m.TTLSeconds) * time.Second)
	return time.Now().After(expiryTime)
}

// LeaseExpired reports whether the ruleset's lease has expired.
func (m *Metadata) LeaseExpired() bool {
	return !time.Now().Before(m.ExpiresAt)
}

// Age returns the age of the cache (time since download, or since the API
// last confirmed it is current).
func (m *Metadata) Age() time.Duration {
	return time.Since(m.freshSince())
}

// IsTooStale checks if the cache is older than the specified maximum age.
func (m *Metadata) IsTooStale(maxAge time.Duration) bool {
	return m.Age() > maxAge
}

// UpdateLastAccessed updates the last accessed timestamp.
func (m *Metadata) UpdateLastAccessed() {
	m.LastAccessed = time.Now()
}

// LoadMetadata loads metadata from a .cache-meta.json file.
func LoadMetadata(path string) (*Metadata, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read metadata file: %w", err)
	}

	var meta Metadata
	if err := json.Unmarshal(data, &meta); err != nil {
		return nil, fmt.Errorf("failed to parse metadata JSON: %w", err)
	}

	return &meta, nil
}

// Save saves the metadata to a .cache-meta.json file.
func (m *Metadata) Save(path string) error {
	return m.save(path, os.Rename)
}

// save persists metadata with an injectable final replacement step for deterministic concurrency testing.
func (m *Metadata) save(path string, replace func(string, string) error) (err error) {
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return fmt.Errorf("cache: failed to marshal metadata: %w", err)
	}

	tempFile, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".*.tmp")
	if err != nil {
		return fmt.Errorf("cache: failed to create temporary metadata file: %w", err)
	}
	tempPath := tempFile.Name()
	tempOpen := true
	defer func() {
		var cleanupErr error
		if tempOpen {
			cleanupErr = tempFile.Close()
		}
		// #nosec G703 -- tempPath is created by os.CreateTemp in this function.
		if tempPath != "" {
			if removeErr := os.Remove(tempPath); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
				cleanupErr = errors.Join(cleanupErr, removeErr)
			}
		}
		if cleanupErr != nil {
			cleanupErr = fmt.Errorf("cache: failed to clean up temporary metadata file: %w", cleanupErr)
			err = errors.Join(err, cleanupErr)
		}
	}()

	if _, err := tempFile.Write(data); err != nil {
		return fmt.Errorf("cache: failed to write metadata file: %w", err)
	}
	if err := tempFile.Sync(); err != nil {
		return fmt.Errorf("cache: failed to sync metadata file: %w", err)
	}
	closeErr := tempFile.Close()
	tempOpen = false
	if closeErr != nil {
		return fmt.Errorf("cache: failed to close metadata file: %w", closeErr)
	}
	if replaceErr := replace(tempPath, path); replaceErr != nil {
		return fmt.Errorf("cache: failed to replace metadata file: %w", replaceErr)
	}
	tempPath = ""

	return nil
}

// NewMetadata creates a new metadata instance.
func NewMetadata(rulesetName, version, checksum string, ttlSeconds int64) *Metadata {
	now := time.Now()
	return &Metadata{
		RulesetName:    rulesetName,
		Version:        version,
		DownloadedAt:   now,
		LastAccessed:   now,
		ChecksumSHA256: checksum,
		TTLSeconds:     ttlSeconds,
	}
}
