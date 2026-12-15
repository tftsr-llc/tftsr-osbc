// SPDX-License-Identifier: AGPL-3.0-only

package numpattern

import "testing"

func TestEditApply(t *testing.T) {
	for _, tc := range []struct {
		name string
		e    Edit
		in   string
		out  string
		ok   bool
	}{
		{"remove left", Edit{RemoveLeft: 1}, "15551234567", "5551234567", true},
		{"remove right", Edit{RemoveRight: 2}, "5551234", "55512", true},
		{"both ends", Edit{RemoveLeft: 1, RemoveRight: 1}, "12345", "234", true},
		{"prefix", Edit{Prefix: "1"}, "5551234567", "15551234567", true},
		{"suffix", Edit{Suffix: "00"}, "555", "55500", true},
		{"all four", Edit{RemoveLeft: 2, RemoveRight: 1, Prefix: "9", Suffix: "7"}, "0155512", "955517", true},
		{"nothing to do", Edit{}, "123", "123", true},
		{"removes the whole number", Edit{RemoveLeft: 3}, "123", "", false},
		{"removes more than there is", Edit{RemoveLeft: 2, RemoveRight: 2}, "123", "", false},
		{"leaves one digit", Edit{RemoveLeft: 1, RemoveRight: 1}, "123", "2", true},
		{"too long a result", Edit{Prefix: "1234567890123456"}, "12345678901234567", "", false},
		{"the longest result", Edit{Prefix: "1234567890123456"}, "1234567890123456", "12345678901234561234567890123456", true},
		{"not digits", Edit{RemoveLeft: 1}, "1a3", "", false},
		{"empty", Edit{Prefix: "9"}, "", "", false},
	} {
		out, ok := tc.e.Apply(tc.in)
		if out != tc.out || ok != tc.ok {
			t.Errorf("%s: Apply(%q) = %q, %v; want %q, %v", tc.name, tc.in, out, ok, tc.out, tc.ok)
		}
	}
}

func TestEditValidate(t *testing.T) {
	for _, tc := range []struct {
		name string
		e    Edit
		ok   bool
	}{
		{"remove left", Edit{RemoveLeft: 3}, true},
		{"the most", Edit{RemoveLeft: MaxRemove, RemoveRight: MaxRemove, Prefix: "1234567890123456", Suffix: "1234567890123456"}, true},
		{"nothing", Edit{}, false},
		{"negative left", Edit{RemoveLeft: -1, Prefix: "1"}, false},
		{"negative right", Edit{RemoveRight: -1, Prefix: "1"}, false},
		{"removes too many", Edit{RemoveLeft: MaxRemove + 1}, false},
		{"prefix too long", Edit{Prefix: "12345678901234567"}, false},
		{"suffix too long", Edit{Suffix: "12345678901234567"}, false},
		{"prefix not digits", Edit{Prefix: "+1"}, false},
		{"suffix not digits", Edit{Suffix: "1#"}, false},
		{"prefix with a space", Edit{Prefix: "1 "}, false},
	} {
		if err := tc.e.Validate(); (err == nil) != tc.ok {
			t.Errorf("%s: Validate = %v, want ok=%v", tc.name, err, tc.ok)
		}
	}
}

// the number a pattern takes can be cut only as far as the pattern's shortest number
func TestPatternMinLength(t *testing.T) {
	for pattern, want := range map[string]int{"911": 3, "911*": 3, "1xx5": 4, "[2-9]11": 3, "*": 0, "x*": 1} {
		p, err := Parse(pattern)
		if err != nil {
			t.Fatal(err)
		}
		if got := p.MinLen(); got != want {
			t.Errorf("MinLen(%q) = %d, want %d", pattern, got, want)
		}
	}
}

func TestEditCanYield(t *testing.T) {
	for _, tc := range []struct {
		name    string
		pattern string
		e       Edit
		target  string
		want    bool
	}{
		{"strip the 9 of 9911", "9xx*", Edit{RemoveLeft: 1}, "911", true},
		{"strip the 9 of a long number", "9xxxxxxx*", Edit{RemoveLeft: 1}, "911", false},
		{"the digit is not allowed there", "9[0-8]x*", Edit{RemoveLeft: 1}, "911", false},
		{"a suffix", "91", Edit{Suffix: "1"}, "911", true},
		{"a prefix", "11", Edit{Prefix: "9"}, "911", true},
		{"a prefix on the wrong digit", "12", Edit{Prefix: "9"}, "911", false},
		{"the end removed", "119", Edit{RemoveRight: 1, Prefix: "9"}, "911", true},
		{"nothing makes it", "5xx", Edit{Prefix: "1"}, "911", false},
		{"too short a pattern", "9", Edit{RemoveLeft: 0, Suffix: "11"}, "911", true},
		{"a star past the end", "9*", Edit{RemoveLeft: 1, Prefix: "91"}, "911", true},
		{"a star that has to be longer", "99xxx*", Edit{RemoveLeft: 1}, "911", false},
	} {
		p, err := Parse(tc.pattern)
		if err != nil {
			t.Fatal(err)
		}
		if got := p.CanYield(tc.e, tc.target); got != tc.want {
			t.Errorf("%s: CanYield = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// the answer agrees with trying every number of a small alphabet
func TestCanYieldAgreesWithTryingNumbers(t *testing.T) {
	patterns := []string{"9xx*", "x119", "1[19]x", "91", "11", "*", "x*", "[19]1[19]"}
	edits := []Edit{{RemoveLeft: 1}, {RemoveRight: 1}, {Prefix: "9"}, {Suffix: "1"}, {RemoveLeft: 1, Suffix: "1"}, {RemoveRight: 1, Prefix: "9"}}
	var numbers []string
	var gen func(prefix string, n int)
	gen = func(prefix string, n int) {
		if n == 0 {
			return
		}
		for _, d := range "019" {
			numbers = append(numbers, prefix+string(d))
			gen(prefix+string(d), n-1)
		}
	}
	gen("", 6)
	for _, ps := range patterns {
		p, _ := Parse(ps)
		for _, e := range edits {
			if e.Validate() != nil || e.RemoveLeft+e.RemoveRight >= max(p.MinLen(), 1) && p.MinLen() > 0 {
				continue
			}
			tried := false
			for _, n := range numbers {
				if out, ok := e.Apply(n); p.Match(n) && ok && out == "911" {
					tried = true
					break
				}
			}
			// numbers of the alphabet only: a yes from trying is a yes from CanYield
			if tried && !p.CanYield(e, "911") {
				t.Errorf("%q with %+v: a number gives 911, CanYield says no", ps, e)
			}
		}
	}
}
