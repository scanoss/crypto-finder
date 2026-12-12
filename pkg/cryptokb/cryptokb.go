// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: GPL-2.0-only

// Package cryptokb exposes crypto-finder's embedded library-contract YAML
// knowledge base and language hints so external call-graph builders running
// github.com/scanoss/reach directly can install the same contracts without
// spawning the crypto-finder binary.
package cryptokb

import (
	"io/fs"

	"github.com/scanoss/reach/callgraph/contracts"

	internal "github.com/scanoss/crypto-finder/internal/cryptokb"
)

// FS returns the embedded contract YAML filesystem (one directory per
// ecosystem: c, cpp, go, java, node, python, rust).
func FS() fs.FS {
	return internal.Files()
}

// Hints returns the language-level contracts hints used during call-graph
// construction (Java wildcard tie-breaking and return-type inference triggers).
func Hints() contracts.Hints {
	return internal.Hints()
}

// Install registers the embedded contracts and hints with reach's callgraph
// contracts loader. Importing this package also installs them as the default;
// calling Install restores them after a custom contracts.SetSource override.
func Install() {
	contracts.SetSource(internal.Files())
	contracts.SetHints(internal.Hints())
}

// Load returns the merged KnowledgeBase for ecosystem from the currently
// installed contracts source.
func Load(ecosystem string) (*contracts.KnowledgeBase, error) {
	return contracts.ForEcosystem(ecosystem)
}
