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

// Package configfiles tells which files a scan reads as configuration, from
// the same patterns the scan uses.
package configfiles

import "github.com/scanoss/crypto-finder/internal/configscan"

// Reads reports whether a scan may read path (slash-separated, under the scanned tree) as
// configuration by its path alone; exclusions (built-in or --exclude) and PEM-only files are not judged.
func Reads(path string) bool { return configscan.MayRead(path) }
