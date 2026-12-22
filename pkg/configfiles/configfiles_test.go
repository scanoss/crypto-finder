// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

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
