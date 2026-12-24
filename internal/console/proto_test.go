// SPDX-License-Identifier: AGPL-3.0-only

package console

import (
	"strings"
	"testing"
)

func TestCleanLeavesNothingATerminalObeys(t *testing.T) {
	for in, want := range map[string]string{
		"plain\nline": "plain\nline", "a\tb": "a    b", "\x1b]0;title\x07x": "?]0;title?x", "\x1b[2J": "?[2J", "a\rb": "ab", "\u009b31m": "?31m",
		"\u202eabc": "?abc", "x\x00y": "x?y", "\xff": "?", "caf\u00e9": "caf\u00e9", "\u200bz": "?z",
	} {
		if got := Clean(in); got != want {
			t.Errorf("%q became %q, not %q", in, got, want)
		}
	}
	if s := CleanLine(strings.Repeat("a\n", 1000), 50); len(s) > 60 || strings.Contains(s, "\n") {
		t.Errorf("%q", s)
	}
}

func TestReadRequestIsStrict(t *testing.T) {
	if q, err := ReadRequest(strings.NewReader(`{"words":["show","status"],"source":"console"}`)); err != nil || len(q.Words) != 2 {
		t.Fatal(q, err)
	}
	for _, s := range []string{"", "x", "[]", `{"words":["a"],"run":"sh"}`, `{"words":[` + strings.Repeat(`"a",`, 100) + `"a"]}`, `{"secret":"` + strings.Repeat("a", MaxSecret+1) + `"}`, `{"key":"` + strings.Repeat("a", 101) + `"}`} {
		if _, err := ReadRequest(strings.NewReader(s)); err == nil {
			t.Errorf("%.60q was taken", s)
		}
	}
}
