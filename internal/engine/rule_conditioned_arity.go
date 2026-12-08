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

package engine

import (
	"strconv"
	"strings"
)

// callPatternArity is the argument count of a call pattern parseCall
// accepts: "N" for exactly N arguments, "N+" for at least N when an argument
// is an ellipsis (`...`, `$...ARGS`). It reports false for any other pattern
// and for an argument whose count a pattern cannot fix, such as a Python
// `*args` or `**kwargs`.
func callPatternArity(pattern string) (string, bool) {
	call, ok := parseCall(pattern)
	if !ok {
		return "", false
	}
	count, variadic := 0, false
	for _, arg := range splitPatternArguments(call.args) {
		switch {
		case arg == "...", strings.HasPrefix(arg, "$..."):
			variadic = true
		case strings.HasPrefix(arg, "*"):
			return "", false
		default:
			count++
		}
	}
	arity := strconv.Itoa(count)
	if variadic {
		arity += "+"
	}
	return arity, true
}

// splitPatternArguments splits the text inside a call's parentheses at its
// top-level commas, outside brackets and string literals.
func splitPatternArguments(args string) []string {
	if strings.TrimSpace(args) == "" {
		return nil
	}
	var out []string
	depth, start := 0, 0
	for i := 0; i < len(args); i++ {
		switch c := args[i]; c {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		case '"', '\'', '`':
			for i++; i < len(args) && args[i] != c; i++ {
				if args[i] == '\\' {
					i++
				}
			}
		case ',':
			if depth == 0 {
				out = append(out, strings.TrimSpace(args[start:i]))
				start = i + 1
			}
		}
	}
	return append(out, strings.TrimSpace(args[start:]))
}

// ArityAdmits reports whether a call passing args may be one the rule's
// patterns match, given the argument counts arities lists (ruleCryptoArities).
// A rule with no arities, a call whose arguments the parser did not record,
// and a call spreading a list into its arguments (`f(*a)`, `f(...a)`) are
// never ruled out.
func ArityAdmits(arities, args []string) bool {
	if len(arities) == 0 || len(args) == 0 {
		return true
	}
	for _, arg := range args {
		if arg = strings.TrimSpace(arg); strings.HasPrefix(arg, "*") || strings.HasPrefix(arg, "...") {
			return true
		}
	}
	for _, arity := range arities {
		minimum, variadic := strings.CutSuffix(arity, "+")
		n, err := strconv.Atoi(minimum)
		if err != nil {
			return true
		}
		if len(args) == n || (variadic && len(args) > n) {
			return true
		}
	}
	return false
}
