// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: GPL-2.0-only

package cryptokb_test

// auditedNodeKeySizeRoles classifies every node keySize role; see
// auditedKeySizeRoles for the key format and the units.
var auditedNodeKeySizeRoles = map[string]keySizeUnit{
	// library node-crypto: modulusLength, primeLength and the HMAC/AES length are bits (doc/api/crypto.md); namedCurve is a curve.
	"node|crypto.generateKeyPairSync|1.modulusLength":      unitBits,
	"node|crypto.generateKeyPairSync|1.namedCurve":         unitCurve,
	"node|crypto.generateKeyPairSync|1.primeLength":        unitBits,
	"node|crypto.generateKeyPair|1.modulusLength":          unitBits,
	"node|crypto.generateKeyPair|1.namedCurve":             unitCurve,
	"node|crypto.generateKeyPair|1.primeLength":            unitBits,
	"node|crypto.generateKeySync|1.length":                 unitBits,
	"node|crypto.generateKey|1.length":                     unitBits,
	"node|node:crypto.generateKeyPairSync|1.modulusLength": unitBits,
	"node|node:crypto.generateKeyPairSync|1.namedCurve":    unitCurve,
	"node|node:crypto.generateKeyPairSync|1.primeLength":   unitBits,
	"node|node:crypto.generateKeyPair|1.modulusLength":     unitBits,
	"node|node:crypto.generateKeyPair|1.namedCurve":        unitCurve,
	"node|node:crypto.generateKeyPair|1.primeLength":       unitBits,
	"node|node:crypto.generateKeySync|1.length":            unitBits,
	"node|node:crypto.generateKey|1.length":                unitBits,
}
