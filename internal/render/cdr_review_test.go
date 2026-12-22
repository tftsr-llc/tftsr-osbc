// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/binrpc"
	"github.com/tftsr-llc/tftsr-osbc/internal/cdr"
	"github.com/tftsr-llc/tftsr-osbc/internal/config"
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

// L1: the queue is Shards tables, and the longest dump of one of them, at the budget and for the whole life of an entry, is under half of what a reply carries.
func TestNoTableOfTheQueueCanFillAReply(t *testing.T) {
	if cdrCapTrust != 250 || cdrCapPre != 25 || cdrCapStrang != 10 {
		t.Fatalf("the budgets are %d, %d and %d", cdrCapTrust, cdrCapPre, cdrCapStrang)
	}
	rate := cdrCapTrust + cdrCapPre + cdrCapStrang
	perShard := rate * cdrQueueLife * cdrMaxEntry / cdr.Shards
	if perShard >= binrpc.MaxReply/2 {
		t.Fatalf("%d records a second x %d s x %d bytes / %d tables = %d, not under %d", rate, cdrQueueLife, cdrMaxEntry, cdr.Shards, perShard, binrpc.MaxReply/2)
	}
	// the whole queue is in shared memory too: at the worst a quarter of the default size, with what a table's cell costs
	if whole := rate * cdrQueueLife * (cdrMaxEntry + 100); whole >= config.DefaultSharedMemory<<20/4 {
		t.Fatalf("the whole queue is %d bytes of shared memory", whole)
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

// the queue's tables are all defined, small, short lived, and a record goes to the one its identifier names
func TestTheQueueIsShardedByTheIdentifier(t *testing.T) {
	f := mustRender(t, base())
	cfg := f["kamailio.cfg"]
	for _, name := range cdr.QueueTables() {
		if !strings.Contains(cfg, `"`+name+`=>size=11;autoexpire=120;"`) {
			t.Errorf("table %s is not defined as small and short lived", name)
		}
		if !strings.Contains(cdrRoute(t, f, "CDR_PUT"), "$sht("+name+"=>$var(cdr_id)) = $var(cdr_val);") {
			t.Errorf("a record cannot go to %s", name)
		}
	}
	if strings.Contains(cfg, `"cdrq=>`) || strings.Contains(cfg, "$sht(cdrq=>") {
		t.Error("the single table is still used")
	}
	put := cdrRoute(t, f, "CDR_PUT")
	if !strings.Contains(put, "$(var(cdr_id){s.substr,0,1})") {
		t.Error("the table is not chosen by the first character of the identifier")
	}
	if n := strings.Count(cfg, "cdrq"); n < cdr.Shards {
		t.Errorf("%d mentions", n)
	}
}

// binrpc_max_body_size is in KB (the ctl module's documentation): the reply the script can send is what the client takes at most.
func TestTheControlSocketCanSendWhatTheClientTakes(t *testing.T) {
	f := mustRender(t, base())
	m := regexp.MustCompile(`modparam\("ctl", "binrpc_max_body_size", ([0-9]+)\)`).FindStringSubmatch(f["kamailio.cfg"])
	if m == nil {
		t.Fatal("no binrpc_max_body_size")
	}
	kb, _ := strconv.Atoi(m[1])
	if kb<<10 != binrpc.MaxReply {
		t.Fatalf("the script sends %d KB, the client takes %d bytes", kb, binrpc.MaxReply)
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
