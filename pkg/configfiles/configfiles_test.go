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

package configfiles_test

import (
	"testing"

	"github.com/scanoss/crypto-finder/pkg/configfiles"
)

func TestReads(t *testing.T) {
	for path, want := range map[string]bool{
		"deploy/nginx/nginx.conf":            true,
		"etc/nginx/sites-available/mysite":   true,
		"docker/conf.d/app.conf":             true,
		"certs/server.crt":                   true,
		"certs/server.der":                   true,
		"deploy/openssl.cnf":                 true,
		"db/postgresql.conf":                 true,
		"etc/nginx/sites-available/site.bak": false,
		"etc/nginx/sites-available/README":   false,
		"examples/nginx/nginx.conf":          false,
		"pkg/tls/testdata/server.pem":        false,
		"src/main.go":                        false,
		"docs/setup.md":                      false,
		"Makefile":                           false,
	} {
		if got := configfiles.Reads(path); got != want {
			t.Errorf("Reads(%q) = %v, want %v", path, got, want)
		}
	}
}
