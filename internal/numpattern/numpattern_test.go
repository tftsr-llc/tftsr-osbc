// SPDX-License-Identifier: AGPL-3.0-only

package numpattern

import (
	"math/rand/v2"
	"regexp"
	"strings"
	"testing"
)

func TestMatch(t *testing.T) {
	for pattern, tc := range map[string]struct{ yes, no []string }{
		"911":          {[]string{"911"}, []string{"", "91", "9111", "1911"}},
		"911*":         {[]string{"911", "9112", "9110000"}, []string{"91", "1911", "911a", "911 "}},
		"1xx5":         {[]string{"1005", "1995"}, []string{"105", "10005", "1a05"}},
		"[2-9]11":      {[]string{"211", "911"}, []string{"111", "011", "2-11"}},
		"[135]0":       {[]string{"10", "30", "50"}, []string{"20", "130"}},
		"1[0-24-9]*":   {[]string{"10", "12", "149999"}, []string{"13", "135", "1"}},
		"*":            {[]string{"0", "15551234567"}, []string{"", "+1", "a"}},
		"x*":           {[]string{"0", "42"}, []string{""}},
		"555[0-4]xxx#": {nil, nil}, // not part of the syntax, see TestParseRefuses
	} {
		p, err := Parse(pattern)
		if tc.yes == nil {
			continue
		}
		if err != nil {
			t.Errorf("Parse(%q): %v", pattern, err)
			continue
		}
		for _, n := range tc.yes {
			if !p.Match(n) {
				t.Errorf("%q does not match %q", pattern, n)
			}
		}
		for _, n := range tc.no {
			if p.Match(n) {
				t.Errorf("%q matches %q", pattern, n)
			}
		}
	}
}

func TestParseRefuses(t *testing.T) {
	for _, s := range []string{
		"", "+1", "1#", "1.", "a", "X", "1**", "1*2", "[", "[]", "[1", "1]", "[9-2]", "[2-]", "[-9]", "[a-z]", "[[1]", "[^1]",
		"1 2", "1\n", "1$", "1)", "1|2", strings.Repeat("1", MaxLength+1),
	} {
		if p, err := Parse(s); err == nil {
			t.Errorf("Parse(%q) = %v, want an error", s, p)
		}
	}
}

// The expression the script tests with says what Match says, for any pattern and number.
func TestTheExpressionAgreesWithMatch(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2)) //nolint:gosec // test input, the same every run
	pick := func(from []string) string { return from[r.IntN(len(from))] }
	atoms := []string{"0", "1", "5", "9", "x", "[2-9]", "[01]", "[0-24-9]", "[5]"}
	for range 3000 {
		var pattern strings.Builder
		for range r.IntN(6) {
			pattern.WriteString(pick(atoms))
		}
		if pattern.Len() == 0 || r.IntN(3) == 0 {
			pattern.WriteString("*")
		}
		p, err := Parse(pattern.String())
		if err != nil {
			t.Fatalf("Parse(%q): %v", pattern.String(), err)
		}
		expr := regexp.MustCompile(p.Regexp())
		for range 200 {
			var n strings.Builder
			for range r.IntN(9) {
				n.WriteString(pick([]string{"0", "1", "2", "3", "5", "9", "0", "1", "a", "+"}))
			}
			if got, want := expr.MatchString(n.String()), p.Match(n.String()); got != want {
				t.Fatalf("%q on %q: the expression %q says %v, Match says %v", pattern.String(), n.String(), p.Regexp(), got, want)
			}
		}
	}
}

// Covers says whether every number of the second pattern is a number of the first.
func TestCovers(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		want bool
	}{
		{"*", "911", true}, {"*", "1*", true}, {"1*", "*", false}, {"1*", "1555", true}, {"1*", "1", true}, {"1*", "[12]5", false},
		{"[12]*", "15*", true}, {"1xx", "155", true}, {"1xx", "15", false}, {"1xx", "155*", false}, {"155", "1xx", false},
		{"15x*", "1*", false},
		// a number has a digit at least, so "x*" is every number
		{"x*", "*", true}, {"[0-9]*", "*", true}, {"xx*", "*", false}, {"xx*", "x*", false}, {"1x*", "1*", false}, {"xx*", "15", true}, {"[0-9]", "x", true}, {"x", "[0-8]", true}, {"[0-8]", "x", false},
	} {
		a, errA := Parse(tc.a)
		b, errB := Parse(tc.b)
		if errA != nil || errB != nil {
			t.Fatalf("%q %q: %v %v", tc.a, tc.b, errA, errB)
		}
		if got := a.Covers(b); got != tc.want {
			t.Errorf("%q covers %q = %v, want %v", tc.a, tc.b, got, tc.want)
		}
	}
}

// Names says whether the pattern is written for numbers that begin with these digits, digit for digit.
func TestNames(t *testing.T) {
	for pattern, want := range map[string]bool{"911": true, "911*": true, "9112": true, "91x": false, "[9]11": true, "[89]11": false, "xxx": false, "*": false, "91": false, "19*": false} {
		p, err := Parse(pattern)
		if err != nil {
			t.Fatal(err)
		}
		if got := p.Names("911"); got != want {
			t.Errorf("%q names 911 = %v, want %v", pattern, got, want)
		}
	}
}

// Nothing but Parse makes a pattern that takes a number: one that was not parsed takes none, in the script as in Match.
func TestAnUnparsedPatternTakesNothing(t *testing.T) {
	var p Pattern
	if expr := regexp.MustCompile(p.Regexp()); expr.MatchString("5") || p.Match("5") {
		t.Errorf("%q takes a number", p.Regexp())
	}
}
