// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/binrpc"
)

// M1: the BYE that ends the call of a fork branch that lost has the call's Call-ID; it must not end the winner's record nor free the winner's slot.
func TestTheBYEOfAForkLoserEndsNothingOfTheWinner(t *testing.T) {
	f := mustRender(t, forked())
	ev := eventBody(t, f, "event_route[tm:local-request]")
	guard := strings.Index(ev, "$var(fkbk) =")
	if guard < 0 || !strings.Contains(ev, "forkbye=>") {
		t.Fatalf("the BYE of a loser is not told apart:\n%s", ev)
	}
	for _, later := range []string{"$sht(calls=>$var(ckey)) = $null;", "route(CDR_LOCAL);"} {
		if i := strings.Index(ev, later); i < 0 || i < guard {
			t.Errorf("%q at %d is not after the loser test at %d", later, i, guard)
		}
	}
	g := ev[guard:strings.Index(ev, "$sht(calls=>$var(ckey)) = $null;")]
	if !strings.Contains(g, "$tt") || !strings.Contains(g, "return;") {
		t.Errorf("the loser test does not use the To-tag or leave:\n%s", g)
	}
	if strings.Contains(eventBody(t, mustRender(t, base()), "event_route[tm:local-request]"), "forkbye") {
		t.Error("a table that does not exist is read")
	}
}

// M2: the maintenance answer names variables, not text.
func TestAMaintenanceRefusalIsRecordedWithItsStatus(t *testing.T) {
	f := mustRender(t, base())
	body := cdrRoute(t, f, "MAINT")
	if strings.Contains(body, `$var(cdr_c) = "$var(mcode)";`) || strings.Contains(body, `$var(cdr_r) = "$var(mreason)";`) {
		t.Errorf("the status is stored as the text of a variable:\n%s", body)
	}
	for _, want := range []string{`$var(cdr_c) = "" + $var(mcode);`, `$var(cdr_r) = $var(mreason);`} {
		if !strings.Contains(body, want) {
			t.Errorf("no %q in\n%s", want, body)
		}
	}
	inOrder(t, body, "$var(cdr_c) = ", "route(CDR_SL);", "sl_send_reply(")
}

// L2: a refusal before the dialog has its own budget, and the budget is looked at before the record is built.
func TestRefusalsHaveTheirOwnBudgetLookedAtBeforeTheRecordIsBuilt(t *testing.T) {
	f := mustRender(t, base())
	sl := cdrRoute(t, f, "CDR_SL")
	if !strings.Contains(sl, `$var(cdr_class) = "p";`) || !strings.Contains(sl, `$var(cdr_class) = "u";`) {
		t.Errorf("no class for refusals before the dialog:\n%s", sl)
	}
	// in the branch of a call with no dialog: the class, the look at the budget, then the head
	_, nodlg, _ := strings.Cut(sl, "} else {")
	inOrder(t, nodlg, "route(SRC_TRUSTED);", "route(CDR_OVER);", "route(CDR_HEAD);")
	if !strings.Contains(nodlg, "$var(cdr_over) == 1") {
		t.Error("the answer of the look at the budget is not used")
	}
	over := cdrRoute(t, f, "CDR_OVER")
	if !strings.Contains(over, "cdrrate=>") || strings.Contains(over, "$shtinc") {
		t.Errorf("the look at the budget counts or reads nothing:\n%s", over)
	}
	put := cdrRoute(t, f, "CDR_PUT")
	if !strings.Contains(put, `$var(cdr_class) == "p"`) {
		t.Error("the class of the refusals has no cap of its own")
	}
}

// L3: the reason of a trunk's answer is cut when it is kept with the dialog.
func TestTheReasonOfATrunkIsCutBeforeItIsKept(t *testing.T) {
	f := mustRender(t, base())
	body := cdrRoute(t, f, "CDR_FAILSET")
	if !strings.Contains(body, "$dlg_var(cdr_rs) = $(T_rpl($rr){s.substr,0,64});") {
		t.Errorf("the reason is kept as it came:\n%s", body)
	}
}

// L1: what the queue can hold, at its budget, for its whole life, is half of what one reply of the control socket carries at most.
func TestTheQueueCannotFillAReply(t *testing.T) {
	rate := cdrCapTrust + cdrCapPre + cdrCapStrang
	worst := rate * cdrQueueLife * cdrMaxEntry
	if worst >= binrpc.MaxReply/2 {
		t.Fatalf("%d records a second x %d s x %d bytes = %d, not under %d", rate, cdrQueueLife, cdrMaxEntry, worst, binrpc.MaxReply/2)
	}
	f := mustRender(t, base())
	for _, n := range []string{"CDR_HEX64", "CDR_HEX96", "CDR_HEX128"} {
		cdrRoute(t, f, n)
	}
	if strings.Contains(f["kamailio.cfg"], "CDR_HEX160") || strings.Contains(f["kamailio.cfg"], "CDR_HEX256") {
		t.Error("a field has the old cut")
	}
	if !strings.Contains(cdrRoute(t, f, "CDR_HEAD"), "route(CDR_HEX128);") || !strings.Contains(cdrRoute(t, f, "CDR_SFX"), "route(CDR_HEX96);") {
		t.Error("the Call-ID and the destination are not cut to their caps")
	}
}

// A refused call from a source that is not a trunk, with no trunk to go to, has no direction to tell.
func TestACallWithNeitherIngressNorEgressHasNoDirection(t *testing.T) {
	f := mustRender(t, base())
	dir := cdrRoute(t, f, "CDR_DIR")
	if !strings.Contains(dir, `$var(cdr_dir) = "unknown";`) {
		t.Errorf("no unknown direction:\n%s", dir)
	}
}
