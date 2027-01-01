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

package scan

import (
	"github.com/scanoss/reach/fragbuild"
	"github.com/scanoss/reach/graphfrag"

	"github.com/scanoss/crypto-finder/internal/entities"
)

// attachChainConditions gives each application frame the conditions its call
// to the next frame runs under, and the last frame those of the crypto call.
// A frame whose file the graph did not read them from carries none: an empty
// list would claim its call is unconditional. The graph reads the project's
// files only, never a dependency's.
func attachChainConditions(ctx *exportBuildContext, chains [][]callGraphChainNode, asset entities.CryptographicAsset) {
	// Every function body is a block, read in the same pass as its
	// conditions, so a file with blocks and no conditions has none.
	if ctx.graph == nil || len(ctx.graph.GoBlocks) == 0 {
		return
	}
	if ctx.goGuards == nil {
		ctx.goGuards = fragbuild.GoGuardsByFunction(ctx.graph)
	}
	for _, chain := range chains {
		for i := range chain {
			frame := &chain[i]
			if frame.Conditions != nil {
				continue
			}
			decl := ctx.graph.Functions[frame.FunctionKey]
			if decl == nil || len(ctx.graph.GoBlocks[decl.FilePath]) == 0 {
				continue
			}
			line, col := onwardCall(chain, i, asset)
			frame.Conditions = graphfrag.ConditionsAt(ctx.goGuards[frame.FunctionKey], line, col)
		}
	}
}

// onwardCall is where the chain moves on from frame i: the call into the next
// frame, or the crypto call on the last one. col is 0 when unknown.
func onwardCall(chain []callGraphChainNode, i int, asset entities.CryptographicAsset) (line, col int) {
	if i+1 < len(chain) {
		if call := chain[i+1].EntryCall; call != nil {
			return call.Line, call.CallSiteColumn
		}
		return 0, 0
	}
	call := chain[i].CryptoCall
	if call != nil && call.Line > 0 && call.Line != asset.StartLine {
		return call.Line, 0
	}
	return asset.StartLine, asset.StartCol
}
