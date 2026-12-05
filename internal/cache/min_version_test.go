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
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"

	"github.com/scanoss/crypto-finder/internal/ruleset/rulesettest"
)

func TestNeedsNewer(t *testing.T) {
	for _, tc := range []struct {
		minimum, running string
		want             bool
	}{
		{"", "1.0.5", false},
		{"1.1.0", "1.0.5", true},
		{"1.1.0", "v1.0.5", true},
		{"1.1.0", "1.1.0", false},
		{"1.1.0", "1.2.0", false},
		{"1.1", "1.0.9", true},
		{"1.1.0", "1.1.0-rc.1", true},
		{"1.1.0", "dev", false},
		{"not-a-version", "1.0.5", false},
	} {
		if got := needsNewer(tc.minimum, tc.running); got != tc.want {
			t.Errorf("needsNewer(%q, %q) = %v, want %v", tc.minimum, tc.running, got, tc.want)
		}
	}
}

// A ruleset whose download names a min_crypto_finder above the running
// version is stored with it and warned about once per run, whether it was
// downloaded or read from the cache.
func TestGetRulesetPathWarnsWhenANewerCryptoFinderIsNeeded(t *testing.T) {
	var logs bytes.Buffer
	saved := log.Logger
	log.Logger = zerolog.New(&logs)
	t.Cleanup(func() { log.Logger = saved })

	signer := rulesettest.NewSigner(t, "test-key-1", true)
	issued := rulesettest.Issue(t, signer, "dca", "v1.40.0", testRules, time.Now().Add(30*24*time.Hour))
	issued.MinCryptoFinder = "1.1.0"
	srv := rulesettest.NewServer(t, issued)
	m := newLeasedManager(t, srv.URL)
	m.runningVersion = "1.0.5"

	for range 2 {
		if _, err := m.GetRulesetPath(context.Background(), "dca", "latest"); err != nil {
			t.Fatal(err)
		}
	}
	meta, err := LoadMetadata(filepath.Join(m.getRulesetCachePath("dca", "latest"), metadataFileName))
	if err != nil {
		t.Fatal(err)
	}
	if meta.MinCryptoFinder != "1.1.0" {
		t.Errorf("metadata min_crypto_finder = %q, want 1.1.0", meta.MinCryptoFinder)
	}
	out := logs.String()
	if n := strings.Count(out, "needs a newer crypto-finder"); n != 1 ||
		!strings.Contains(out, `"min_crypto_finder":"1.1.0"`) || !strings.Contains(out, `"crypto_finder":"1.0.5"`) {
		t.Errorf("warnings (%d) = %s", n, out)
	}

	// A crypto-finder at or above the minimum is not warned.
	logs.Reset()
	current := newLeasedManager(t, srv.URL)
	current.runningVersion = "1.1.0"
	if _, err := current.GetRulesetPath(context.Background(), "dca", "latest"); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(logs.String(), "needs a newer crypto-finder") {
		t.Errorf("warned a current crypto-finder: %s", logs.String())
	}
}
