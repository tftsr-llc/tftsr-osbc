// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"regexp"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// C1: the BYE that ends a loser's call is marked in the one route that sends it, so that every way a loser's 2xx comes (with the transaction still there, or late)
// marks it first.
func TestEveryPathOfAForkLoserMarksItsBYEBeforeItIsSent(t *testing.T) {
	f := mustRender(t, forked())
	cfg := f["kamailio.cfg"]
	loser := block(t, cfg, "route[FORK_LOSER] {")
	mark := strings.Index(loser, "$sht(forkbye=>$var(fkb2)) = 1;")
	first := strings.Index(loser, "jsonrpc_exec(")
	if mark < 0 || first < 0 || mark > first {
		t.Fatalf("the mark is at %d, the first request at %d:\n%s", mark, first, loser)
	}
	if !strings.Contains(loser[:mark], `$var(fkb2) = $(ci{s.md5}) + "|" + $tt;`) || !strings.Contains(loser[:mark], "$ft != $tt") {
		t.Errorf("the key or the condition of the mark:\n%s", loser[:mark])
	}
	// the path with the transaction still there reaches route[FORK_LOSER] with no mark of its own, and so it is the route that makes it
	reply := cfg[strings.Index(cfg, "route(FORK_ELECT);"):]
	if i, j := strings.Index(reply, "route(FORK_LOSER);"), strings.Index(reply, "forkbye"); i < 0 || j >= 0 && j < i {
		t.Error("the path of a reply that the transaction still has does not go through route[FORK_LOSER]")
	}
	late := block(t, cfg, "route[LATE_REPLY] {")
	if !strings.Contains(late, `$cs && $var(fkw) != ""`) && !strings.Contains(late, "$ft != $tt") {
		t.Error("the late path does not leave out an answer that is of the caller's own tag")
	}
	if !regexp.MustCompile(`\$var\(fkw\) != "" && .*\$ft != \$tt`).MatchString(late) {
		t.Errorf("the late path has no $ft != $tt:\n%s", late)
	}
}

// M2: a refusal after routing and before the dialog knows the trunk the call was to go to.
func TestARefusalAfterRoutingKnowsItsTrunk(t *testing.T) {
	f := mustRender(t, base())
	entry := cdrRoute(t, f, "CDR_ENTRY")
	if !strings.Contains(entry, `$var(trunkid) = "";`) {
		t.Errorf("the trunk of the last call is still in the worker:\n%s", entry)
	}
	sl := cdrRoute(t, f, "CDR_SL")
	_, nodlg, _ := strings.Cut(sl, "} else {")
	inOrder(t, nodlg, "$var(cdr_tid) = $var(trunkid);", "route(CDR_HEAD);")
	if !strings.Contains(nodlg, "$var(cdr_out) = $var(trunkid);") {
		t.Error("the egress trunk of a refusal after routing is not kept")
	}
}

// M3: a refusal during maintenance has a budget of its own, and a source that is not trusted does not use it.
func TestMaintenanceRefusalsHaveTheirOwnBudget(t *testing.T) {
	f := mustRender(t, base())
	maint := cdrRoute(t, f, "MAINT")
	inOrder(t, maint, "$var(cdr_maint) = 1;", "route(CDR_SL);", "sl_send_reply(")
	if !strings.Contains(cdrRoute(t, f, "CDR_ENTRY"), "$var(cdr_maint) = 0;") {
		t.Error("the mark of a maintenance refusal is not reset")
	}
	sl := cdrRoute(t, f, "CDR_SL")
	inOrder(t, sl, `$var(cdr_class) = "p";`, "route(SRC_TRUSTED);", `$var(cdr_class) = "u";`, `$var(cdr_class) = "m";`, "route(CDR_OVER);")
	_, after, _ := strings.Cut(sl, `$var(cdr_class) = "u";`)
	if !strings.Contains(after[:strings.Index(after, "route(CDR_OVER);")], "$var(cdr_maint) == 1") {
		t.Error("class m is not decided by the mark")
	}
	for _, r := range []string{"CDR_PUT", "CDR_OVER"} {
		if !strings.Contains(cdrRoute(t, f, r), `$var(cdr_class) == "m"`) {
			t.Errorf("route[%s] has no cap for class m", r)
		}
	}
}

// L2: a refusal that was recorded already (an INVITE sent again) is not a drop when it is over the budget.
func TestAnEarlyDropOfARecordedRefusalIsNotCounted(t *testing.T) {
	f := mustRender(t, base())
	over := cdrRoute(t, f, "CDR_OVER")
	inOrder(t, over, "route(CDR_ID_R);", "cdrdone=>$var(cdr_id)", "$var(cdr_over) = 2;")
	sl := cdrRoute(t, f, "CDR_SL")
	if !strings.Contains(sl, "$var(cdr_over) == 1") || !strings.Contains(sl, "$var(cdr_over) > 0") {
		t.Errorf("the drop is counted for what is not recorded and for that only:\n%s", sl)
	}
	if !strings.Contains(cdrRoute(t, f, "CDR_HEAD"), "route(CDR_ID);") {
		t.Error("the identifier is made in two places")
	}
}

// the status and the reason of a refusal are unquoted only when each is exactly one pseudo-variable
func TestARefusalNamesOnePseudoVariableOrIsQuoted(t *testing.T) {
	in := "\tsl_send_reply(\"$var(mcode)\", \"$var(mreason)\");\n\tsl_send_reply(\"$var(a)x\", \"Busy $var(b)\");\n\tsl_send_reply(\"486\", \"$rs\");\n\tsl_send_reply(\"$var(c)$var(d)\", \"x\");"
	out := cdrRefusals(in)
	for _, want := range []string{
		`$var(cdr_c) = "" + $var(mcode);`, `$var(cdr_r) = $var(mreason);`,
		`$var(cdr_c) = "$var(a)x";`, `$var(cdr_r) = "Busy $var(b)";`,
		`$var(cdr_c) = "486";`, `$var(cdr_r) = $rs;`,
		`$var(cdr_c) = "$var(c)$var(d)";`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in\n%s", want, out)
		}
	}
}

// H1: a refusal without a dialog has an identifier of a kind of its own, wherever it is asked for; the one of a call is made for a call only.
func TestARefusalWithoutADialogHasAnIdentifierOfItsOwn(t *testing.T) {
	f := mustRender(t, base())
	r := cdrRoute(t, f, "CDR_ID_R")
	for _, part := range []string{`"r|"`, "$si", "$sp", "$(ru{s.md5})", "$ci", "$ft", "$cs", "$via0(branch)"} {
		if !strings.Contains(r, part) {
			t.Errorf("the identifier of a refusal does not have %s in it", part)
		}
	}
	if strings.Contains(cdrRoute(t, f, "CDR_ID"), `"r|"`) {
		t.Error("the identifier of a call is one of a refusal")
	}
	_, none, _ := strings.Cut(cdrRoute(t, f, "CDR_SL"), "route(CDR_OVER);")
	inOrder(t, none, "route(CDR_HEAD);", "route(CDR_ID_R);", "route(CDR_UNANSWERED);")
	if strings.Contains(cdrRoute(t, f, "CDR_OVER"), "route(CDR_ID);") {
		t.Error("the look at a refusal that was recorded asks for the identifier of a call")
	}
}

// What the integration tests cannot provoke: the loops over the lines of a message end, a value of the dialog is only used for the dialog's own call, and the end of a call that nobody saw has no budget.
func TestTheGuardsOfTheRecordAndTopologyRoutes(t *testing.T) {
	c := base()
	c.TopologyHiding = &config.TopologyHiding{}
	text := mustRender(t, c)["kamailio.cfg"]
	if n := strings.Count(text, "while ($var(tj) <= $var(tcm) && $var(tj) < 32) {") + strings.Count(text, "while ($var(tc) <= $var(tcm) && $var(tc) < 32) {"); n != 3 {
		t.Errorf("%d loops over header lines have both of their bounds, want 3", n)
	}
	f := mustRender(t, base())
	inOrder(t, cdrRoute(t, f, "CDR_FIND"), "$var(cdr_own) = 0;", "if ($dlg_var(ckey) != $null && $dlg_var(ckey) == $var(cdr_ck)) {", "$var(cdr_own) = 1;", "} else if ($var(cdr_own) == 1) {", "$var(cdr_own) == 1 && $dlg(start_ts) > 0")
	if !strings.Contains(cdrRoute(t, f, "CDR_PUT"), `$var(cdr_n) > $var(cdr_cap) && $var(cdr_class) != "l"`) {
		t.Error("a record whose end was not seen can be dropped for the budget")
	}
	if !strings.Contains(cdrRoute(t, f, "CDR_ANSEND"), "$var(cdr_own) == 1 && $var(cdr_dur) >=") {
		t.Error("the flags of a dialog are read for a call that is not its own")
	}
	for _, r := range []string{"CDR_SL", "CDR_FAIL", "CDR_ANSEND"} {
		if !strings.Contains(cdrRoute(t, f, r), "$sht(cdrl=>$var(cdr_pk)) = $null;") {
			t.Errorf("route[%s] leaves what was kept of the call", r)
		}
	}
	inOrder(t, cdrRoute(t, f, "CDR_SFX"), "if ($var(cdr_mv) == 2) {", `$var(cdr_oh) = "?";`)
}
