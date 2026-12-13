// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: GPL-2.0-only

package scan

import "github.com/scanoss/reach/fragbuild"

// DetectRootModule delegates root-module manifest detection to reach/fragbuild
// so standalone scans and component miners derive identical symbol prefixes.
func DetectRootModule(targetDir, ecosystem string) string {
	return fragbuild.DetectRootModule(targetDir, ecosystem)
}
