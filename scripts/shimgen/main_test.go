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

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// The forwarding packages match what shimgen generates from the reach
// version go.mod requires, so a reach bump that changes their API fails here
// until they are regenerated.
func TestForwardingPackagesAreCurrent(t *testing.T) {
	for pkg, importPath := range map[string]string{
		"appreach":    "github.com/scanoss/reach/cryptoreach",
		"conditioned": "github.com/scanoss/reach/cryptoreach/conditioned",
		"pqc":         "github.com/scanoss/reach/cryptoreach/pqc",
		"schema":      "github.com/scanoss/reach/cryptoreach/schema",
	} {
		want, err := generate(importPath, pkg)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join("..", "..", "pkg", pkg, "forward.go")
		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("%s is stale: go run ./scripts/shimgen %s %s > %s", path, importPath, pkg, filepath.Join("pkg", pkg, "forward.go"))
		}
	}
}
