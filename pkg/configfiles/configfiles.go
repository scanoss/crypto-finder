// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

// Package configfiles tells which files a scan with configuration files
// enabled reads, from the same patterns the scan uses.
package configfiles

import "github.com/scanoss/crypto-finder/internal/configscan"

// Reads reports whether a scan run with --config-files may read the file at
// path (slash-separated, relative to the scanned tree), judging by its path
// alone. A PEM block inside a file no pattern names is found only by reading
// it, so such a file reports false.
func Reads(path string) bool { return configscan.MayRead(path) }
