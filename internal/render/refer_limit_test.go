// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"fmt"
	"maps"
	"regexp"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// Owner rule (2026-12-27): a 911 transfer goes over a limit only when it is both a REFER and a FIPS code (the codes of the 911 center's
// transfer_codes); without both, the limit holds on transfers.

func limitBase() config.Config {
	c := psapBase()
	c.Trunks[0].TransferCodes = []string{"48XXX"}
	c.Trunks[0].MaxCalls = 1
	return c
}

// The REFER is a request inside the call: it takes no call slot and no limit is asked about it. With the default for a 911 center the
// ESInet performs the transfer, so there is no new call either.
func TestAReferIsNeverJudgedByACallLimit(t *testing.T) {
	m := mustRender(t, limitBase())["kamailio.cfg"]
	for _, route := range []string{"route[REFER_GATE]", "route[REFER_REWRITE]", "route[REFER_MAY]"} {
		r := scriptPart(t, m, route)
		for _, w := range []string{"get_profile_size", "set_dlg_profile", "lic=>"} {
			if strings.Contains(r, w) {
				t.Errorf("%s holds %q", route, w)
			}
		}
	}
	// no transfer call is awaited when the peer performs the transfer
	wantIn(t, "rewrite", scriptPart(t, m, "route[REFER_REWRITE]"), `if ($var(rpeer) == 0 && ($var(rtx) == 1 || $var(rrep) != "")) {`)
}

// A transfer code means nothing by itself: it is matched only when a 911 center that answered the call sends it in a REFER. A dialled
// code, or one a trunk that is no 911 center asks for, earns nothing.
func TestAFIPSCodeCountsOnlyInTheReferOfA911Centre(t *testing.T) {
	f := mustRender(t, limitBase())
	gate := scriptPart(t, f["kamailio.cfg"], "route[REFER_GATE]")
	wantIn(t, "gate", gate, `if ($var(rpsap) == 1 && $dlg_var(trunk_id) =~ "^carrier-a$" && $var(rnum) =~ "^(48[0-9][0-9][0-9])$") {`)
	const expr = "48[0-9][0-9][0-9]"
	n := 0
	for _, s := range f {
		n += strings.Count(s, expr)
	}
	if n != 1 {
		t.Errorf("the code is matched in %d places, want only route[REFER_GATE]", n)
	}
	// the call that follows is noted as going over only for a 911 center's transfer of a verified emergency
	wantIn(t, "rewrite", scriptPart(t, f["kamailio.cfg"], "route[REFER_REWRITE]"),
		`if ($var(rver) == 1 && $var(rpsap) == 1) {`, `$var(xv) = "" + $var(rtx) + "|-|" + $var(rdest);`)
}

// An attended transfer names no FIPS code, so its call never goes over a limit.
func TestAnAttendedTransferNeverGoesOverALimit(t *testing.T) {
	m := mustRender(t, limitBase())["kamailio.cfg"]
	wantIn(t, "rewrite", scriptPart(t, m, "route[REFER_REWRITE]"), `$var(xv) = "" + $var(rtx) + "|" + $var(xto) + "|0";`)
	take := scriptPart(t, m, "route[XFER_TAKE]")
	wantIn(t, "take", take, "if ($(var(xv){s.select,2,|}) == \"1\") {\n\t\t\tsetflag(5);")
	if strings.Count(take, "setflag(5)") != 1 || strings.Contains(take, "setflag(7)") {
		t.Errorf("only a listed destination goes over:\n%s", take)
	}
}

// censusStates are the state and territory codes of the U.S. Census Bureau's ANSI/FIPS list (national_state2020.txt).
const censusStates = "01 02 04 05 06 08 09 10 11 12 13 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 41 42 " +
	"44 45 46 47 48 49 50 51 53 54 55 56 60 66 69 72 74 78"

var fipsTestRe = regexp.MustCompile(`if \(\$var\(rpe\) == 1 && \$var\(rnum\) =~ "\^([^"]*)\$"\) \{\s*\$var\(rdest\) = 1;`)

// Without being listed, a county FIPS code (a state or territory code and a county that is not 000) counts, and only that: every five-digit
// string is tried against the rendered expression. It counts only on an emergency call the 911 center answered ($var(rpe)).
func TestACountyFIPSCodeNeedsNoListing(t *testing.T) {
	m := mustRender(t, psapBase())["kamailio.cfg"]
	found := fipsTestRe.FindStringSubmatch(scriptPart(t, m, "route[REFER_GATE]"))
	if found == nil {
		t.Fatal("route[REFER_GATE] knows no county FIPS code")
	}
	re := regexp.MustCompile("^" + found[1] + "$")
	states := map[string]bool{}
	for _, s := range strings.Fields(censusStates) {
		states[s] = true
	}
	for i := range 100000 {
		code := fmt.Sprintf("%05d", i)
		if want := states[code[:2]] && code[2:] != "000"; re.MatchString(code) != want {
			t.Fatalf("%s: counts %v, want %v", code, !want, want)
		}
	}
	for _, other := range []string{"4820", "482010", "+48201", "*48201", "48201#"} {
		if re.MatchString(other) {
			t.Errorf("%q counts", other)
		}
	}
}

func TestWithoutA911CentreNoFIPSCodeCounts(t *testing.T) {
	m := mustRender(t, referPass(base(), "carrier-a"))["kamailio.cfg"]
	if fipsTestRe.MatchString(m) {
		t.Error("a configuration with no 911 center matches FIPS codes")
	}
}

func TestTheNumberOfRefersOfACallIsConfigurable(t *testing.T) {
	c := psapBase()
	unset := mustRender(t, c)
	wantIn(t, "gate", scriptPart(t, unset["kamailio.cfg"], "route[REFER_GATE]"), "if ($var(refn) >= 10) {")
	c.Security.Limits.MaxRefersPerCall = 10
	if !maps.Equal(unset, mustRender(t, c)) {
		t.Error("the default written out renders something else")
	}
	c.Security.Limits.MaxRefersPerCall = 3
	wantIn(t, "gate", scriptPart(t, mustRender(t, c)["kamailio.cfg"], "route[REFER_GATE]"), "if ($var(refn) >= 3) {")
}

// REFERs sent back to back are handled by several workers: the count is read again, checked and raised under one lock, once the REFER has passed
// every other check. A refusal gives the lock up and answers the one request.
func TestTheRefersOfACallAreCountedUnderALock(t *testing.T) {
	c := psapBase()
	c.Security.Limits.MaxRefersPerCall = 3
	m := mustRender(t, c)["kamailio.cfg"]
	w := scriptPart(t, m, "route[REFER_REWRITE]")
	const lock, unlock = `sht_lock("xferlk=>refn|$dlg_var(ckey)");`, `sht_unlock("xferlk=>refn|$dlg_var(ckey)");`
	rest := w
	for _, step := range []string{lock, "$var(refn) = $(dlg_var(refn){s.int});", "if ($var(refn) >= 3) {", unlock,
		`$var(rwhy) = "too many transfers of one call";`, "route(REFER_NO);", "$dlg_var(refn) = $var(refn);", unlock} {
		_, after, ok := strings.Cut(rest, step)
		if !ok {
			t.Fatalf("%q is missing or out of order in:\n%s", step, w)
		}
		rest = after
	}
	if n := strings.Count(m, "$dlg_var(refn) = "); n != 1 {
		t.Errorf("the count is raised in %d places", n)
	}
}
