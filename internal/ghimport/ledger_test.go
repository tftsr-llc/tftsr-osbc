// SPDX-License-Identifier: AGPL-3.0-only

package ghimport

import (
	"strings"
	"testing"
)

func TestParseLedger(t *testing.T) {
	good := "# id login kind version date pr\n4242 newbie individual 1.0 2026-11-28 https://github.com/o/r/pull/7\n\n77 designee corporate 1.0 2026-11-29 -\n"
	l, err := ParseLedger(strings.NewReader(good))
	if err != nil || len(l) != 2 || l[4242].Login != "newbie" || l[77].Kind != "corporate" || l[4242].Version != "1.0" {
		t.Fatalf("got %v, %v", l, err)
	}
	bad := map[string]string{
		"a non-numeric id":    "abc newbie individual 1.0 2026-11-28 -\n",
		"a zero id":           "0 newbie individual 1.0 2026-11-28 -\n",
		"a negative id":       "-5 newbie individual 1.0 2026-11-28 -\n",
		"a duplicate id":      "1 a individual 1.0 2026-11-28 -\n1 b individual 1.0 2026-11-28 -\n",
		"an unknown kind":     "1 a admin 1.0 2026-11-28 -\n",
		"a malformed version": "1 a individual one 2026-11-28 -\n",
		"a malformed date":    "1 a individual 1.0 yesterday -\n",
		"too few fields":      "1 a individual 1.0\n",
		"an e-mail address":   "1 a@example.org individual 1.0 2026-11-28 -\n",
		"a bad login":         "1 a/b individual 1.0 2026-11-28 -\n",
	}
	for name, in := range bad {
		if _, err := ParseLedger(strings.NewReader(in)); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	huge := strings.Repeat("# x\n", MaxLedgerLines+1)
	if _, err := ParseLedger(strings.NewReader(huge)); err == nil {
		t.Error("an oversized ledger was accepted")
	}
}

func TestFormatLedgerLineRoundTrips(t *testing.T) {
	e := LedgerEntry{ID: 4242, Login: "newbie", Kind: "individual", Version: "1.0"}
	line, err := FormatLedgerLine(e, "2026-11-28", "https://github.com/o/r/pull/7")
	if err != nil {
		t.Fatal(err)
	}
	l, err := ParseLedger(strings.NewReader(line + "\n"))
	if err != nil || l[4242] != e {
		t.Fatalf("round trip: %v %v", l, err)
	}
}

func TestFormatLedgerLineRefusesWhatWouldCorruptTheFile(t *testing.T) {
	ok := LedgerEntry{ID: 5, Login: "someone", Kind: "individual", Version: "1.0"}
	bad := map[string]func() (LedgerEntry, string, string){
		"a login with a newline": func() (LedgerEntry, string, string) { e := ok; e.Login = "a\nb"; return e, "2026-11-28", "-" },
		"a bot login":            func() (LedgerEntry, string, string) { e := ok; e.Login = "x[bot]"; return e, "2026-11-28", "-" },
		"id zero":                func() (LedgerEntry, string, string) { e := ok; e.ID = 0; return e, "2026-11-28", "-" },
		"a version with a space": func() (LedgerEntry, string, string) { e := ok; e.Version = "1. 0"; return e, "2026-11-28", "-" },
		"an unknown kind":        func() (LedgerEntry, string, string) { e := ok; e.Kind = "x"; return e, "2026-11-28", "-" },
		"a url with a newline":   func() (LedgerEntry, string, string) { return ok, "2026-11-28", "https://x\ny" },
		"a url with a space":     func() (LedgerEntry, string, string) { return ok, "2026-11-28", "https://x y" },
		"a malformed date":       func() (LedgerEntry, string, string) { return ok, "today", "-" },
	}
	for name, f := range bad {
		e, d, u := f()
		if line, err := FormatLedgerLine(e, d, u); err == nil {
			t.Errorf("%s was accepted: %q", name, line)
		}
	}
}

func TestAnOversizedLedgerFileIsAnErrorNotATruncation(t *testing.T) {
	line := "1 a individual 1.0 2026-11-28 -\n"
	big := strings.Repeat("#"+strings.Repeat("x", 1000)+"\n", 5000) // about 5 MB of comments, fewer than the line limit
	if _, err := ParseLedger(strings.NewReader(big + line)); err == nil {
		t.Error("a ledger larger than the byte limit was silently truncated")
	}
}
