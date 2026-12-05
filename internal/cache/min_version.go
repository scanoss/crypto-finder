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
	"path/filepath"

	"github.com/Masterminds/semver/v3"
	"github.com/rs/zerolog/log"
)

// warnIfNewerNeeded warns, once per run and ruleset, when the cached ruleset
// at rulesetPath names a min_crypto_finder above the running version: some
// of its cards are then skipped. A development build, or a version that
// does not parse, is never warned.
func (m *Manager) warnIfNewerNeeded(rulesetPath, name string) {
	metadata, err := LoadMetadata(filepath.Join(rulesetPath, metadataFileName))
	if err != nil || !needsNewer(metadata.MinCryptoFinder, m.runningVersion) {
		return
	}
	key := name + "@" + metadata.Version
	if _, warned := m.warnedMin.LoadOrStore(key, true); warned {
		return
	}
	log.Warn().
		Str("ruleset", name).
		Str("version", metadata.Version).
		Str("min_crypto_finder", metadata.MinCryptoFinder).
		Str("crypto_finder", m.runningVersion).
		Msg("This ruleset needs a newer crypto-finder: cards it cannot read are skipped and their rules not looked for. Upgrade crypto-finder for full coverage")
}

// needsNewer reports whether minimum names a version above running. Either
// side empty or not a version (a "dev" build) reports false.
func needsNewer(minimum, running string) bool {
	if minimum == "" {
		return false
	}
	want, err := semver.NewVersion(minimum)
	if err != nil {
		return false
	}
	have, err := semver.NewVersion(running)
	if err != nil {
		return false
	}
	return have.LessThan(want)
}
