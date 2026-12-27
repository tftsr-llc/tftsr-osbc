// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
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
