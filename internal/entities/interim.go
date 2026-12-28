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

// Package entities defines implementation-only scanner input structures.
package entities

import "github.com/scanoss/reach/cryptoreach/schema"

// OriginCode marks an asset found in source code.
const OriginCode = schema.OriginCode

// OriginConfig marks an asset read from a configuration file, certificate or key.
const OriginConfig = schema.OriginConfig

// InterimFormatVersion is the current version of the interim report schema.
const InterimFormatVersion = schema.InterimFormatVersion

type (
	// InterimReport is the standardized output format for all scanners.
	InterimReport = schema.InterimReport
	// ToolInfo contains metadata about the scanner that produced a report.
	ToolInfo = schema.ToolInfo
	// RulesInfo describes the ruleset that fed a scan.
	RulesInfo = schema.RulesInfo
	// RulesLease identifies the signed lease of a remote ruleset.
	RulesLease = schema.RulesLease
	// Finding represents all cryptographic assets discovered in a single file.
	Finding = schema.Finding
	// CryptographicAsset represents a single detected cryptographic element.
	CryptographicAsset = schema.CryptographicAsset
	// DependencyInfo contains attribution metadata for dependency findings.
	DependencyInfo = schema.DependencyInfo
	// ServedReachability is a reachability verdict a server decided.
	ServedReachability = schema.ServedReachability
	// RuleInfo contains information about the detection rule that identified an asset.
	RuleInfo = schema.RuleInfo
	// ConfigEntry locates an asset read from a configuration file (v1.12+).
	ConfigEntry = schema.ConfigEntry

	// PQCClassification is an asset's post-quantum classification (v1.8+).
	PQCClassification = schema.PQCClassification

	// PQCDeadline is one source's cited schedule for a family.
	PQCDeadline = schema.PQCDeadline

	// ClassicalAssessment is an asset's classical security (v1.11+).
	ClassicalAssessment = schema.ClassicalAssessment

	// ClassicalCitation is one source a classical status rests on.
	ClassicalCitation = schema.ClassicalCitation
)
