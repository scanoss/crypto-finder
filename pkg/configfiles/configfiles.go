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

// Package configfiles tells which files a scan with configuration files
// enabled reads, from the same patterns the scan uses.
package configfiles

import "github.com/scanoss/crypto-finder/internal/configscan"

// Reads reports whether a scan that reports configuration files may read the file at
// path (slash-separated, relative to the scanned tree), judging by its path
// alone. A PEM block inside a file no pattern names is found only by reading
// it, so such a file reports false.
func Reads(path string) bool { return configscan.MayRead(path) }
