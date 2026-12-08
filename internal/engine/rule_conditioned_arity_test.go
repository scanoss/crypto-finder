// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: GPL-2.0-only

package engine

import "testing"

func TestCallPatternArity(t *testing.T) {
	t.Parallel()

	for pattern, want := range map[string]string{
		`Mac.getInstance($ALGO)`:                      "1",
		`Mac.getInstance($ALGO, "BC")`:                "2",
		`Mac.getInstance($ALGO, new XProvider())`:     "2",
		`Mac.getInstance($ALGO, "a,b")`:               "2",
		`Cipher.getInstance($T, ...)`:                 "1+",
		`hashlib.new($N, $...REST)`:                   "1+",
		`new SecretKeySpec($K, f($A, $B))`:            "2",
		`Random.random()`:                             "0",
		`pbkdf2(password=$P, salt=$S, iterations=$I)`: "3",
		`$X.update(...)`:                              "0+",
		`hashlib.new(*$ARGS)`:                         "",
		`hashlib.new(**$KW)`:                          "",
		`if (x)`:                                      "",
	} {
		got, ok := callPatternArity(pattern)
		if got != want || ok != (want != "") {
			t.Errorf("callPatternArity(%q) = %q, %v; want %q", pattern, got, ok, want)
		}
	}
}

func TestArityAdmits(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		arities []string
		args    []string
		want    bool
	}{
		{"unknown arity", nil, []string{"a"}, true},
		{"arguments not recorded", []string{"2"}, nil, true},
		{"exact", []string{"2"}, []string{"a", `"BC"`}, true},
		{"too few", []string{"2"}, []string{"a"}, false},
		{"too many", []string{"1"}, []string{"a", "b"}, false},
		{"at least", []string{"1+"}, []string{"a", "b", "c"}, true},
		{"one of several", []string{"1", "3"}, []string{"a", "b", "c"}, true},
		{"spread", []string{"1"}, []string{"*args", "b"}, true},
		{"unreadable arity", []string{"x"}, []string{"a"}, true},
	}
	for _, tt := range tests {
		if got := ArityAdmits(tt.arities, tt.args); got != tt.want {
			t.Errorf("%s: ArityAdmits(%v, %v) = %v, want %v", tt.name, tt.arities, tt.args, got, tt.want)
		}
	}
}

// A rule's arities are read from every pattern that names its callee; one
// pattern whose count cannot be read leaves the rule unrestricted.
func TestRuleCryptoArities(t *testing.T) {
	t.Parallel()

	rule := &ruleCryptoYAML{PatternEither: []rulePatternYAML{{Pattern: `Mac.getInstance($A, "BC")`}, {Pattern: `Mac.getInstance($A, new P())`}}}
	if got := ruleCryptoArities(rule); len(got) != 1 || got[0] != "2" {
		t.Errorf("arities = %v, want [2]", got)
	}
	rule.PatternEither = append(rule.PatternEither, rulePatternYAML{Pattern: `Mac.getInstance(*$A)`})
	if got := ruleCryptoArities(rule); got != nil {
		t.Errorf("arities = %v, want nil when a pattern's count is unknown", got)
	}
	keyless := &ruleCryptoYAML{PatternEither: []rulePatternYAML{{Pattern: `Mac.getInstance($A, "BC")`}, {Pattern: `"HmacSHA256"`}}}
	if got := ruleCryptoArities(keyless); got != nil {
		t.Errorf("arities = %v, want nil when a pattern gives no callee key", got)
	}
}
