// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"strconv"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// A destination that sends 100 Trying and nothing more has not taken the call: with timers.no_progress_seconds the call moves on after that time, from
// each of the three places where a call can move (a trunk's alternate address, the default trunk of a location overflow, the next name of a rule).

func withNoProgress(c config.Config, s int) config.Config {
	c.Timers.NoProgressSeconds = s
	return c
}

func TestNoProgressTimerIsAbsentUnlessSet(t *testing.T) {
	for name, c := range map[string]config.Config{"rules": failingOver(), "alternates": withAlternate(routedByRules())} {
		for file, body := range mustRender(t, c) {
			if strings.Contains(body, "no progress") || strings.Contains(body, "t_set_fr(8000") {
				t.Errorf("%s: %s mentions the no-progress timer without it being set", name, file)
			}
		}
		if got := block(t, mustRender(t, c)["kamailio.cfg"], "failure_route[MEDIA_FAIL] {"); strings.Contains(got, "$dlg_var(noprog)") {
			t.Errorf("%s: the failure route looks at the timer without it being set", name)
		}
	}
}

func withAlternate(c config.Config) config.Config {
	c.Trunks[0].Alternates = []config.Alternate{{Host: "203.0.113.90", Port: 5060}}
	return c
}

// Every place that arms the 3 s wait for the first reply arms the no-progress wait as the time after a provisional reply too.
func TestEachMovingCallWaitsTheNoProgressTimeAfterAProvisionalReply(t *testing.T) {
	for name, c := range map[string]config.Config{"rules": failingOver(), "alternates": withAlternate(routedByRules())} {
		routes := mustRender(t, withNoProgress(c, 8))["kamailio.cfg"]
		if !strings.Contains(routes, "t_set_fr(8000, 3000);") {
			t.Errorf("%s: no call is given the 8 s wait", name)
		}
		if strings.Contains(routes, "t_set_fr(0, 3000);") {
			t.Errorf("%s: a call is still given only the 3 s wait for the first reply", name)
		}
	}
}

// A destination that rang has taken the call, and from then the ring time is the limit again.
func TestAProvisionalReplyRestoresTheRingTime(t *testing.T) {
	routes := mustRender(t, withNoProgress(failingOver(), 8))["kamailio.cfg"]
	reply := block(t, routes, "onreply_route[MEDIA_REPLY] {")
	inOrder(t, reply, "route(HAS_SDP);", `$dlg_var(progress) = "1";`, "t_set_fr(300000, 0);")
}

// The failure route moves a call whose destination sent 100 and then nothing, but never one that rang.
func TestTheFailureRouteMovesACallThatHadOnly100(t *testing.T) {
	for name, c := range map[string]config.Config{"rules": failingOver(), "alternates": withAlternate(routedByRules())} {
		fail := block(t, mustRender(t, withNoProgress(c, 8))["kamailio.cfg"], "failure_route[MEDIA_FAIL] {")
		if strings.Contains(fail, "t_branch_timeout() && !t_branch_replied()") {
			t.Errorf("%s: a destination that sent 100 Trying is still thought to have answered:\n%s", name, fail)
		}
		if !strings.Contains(fail, "$dlg_var(progress) == $null && ((t_branch_timeout()") {
			t.Errorf("%s: the move no longer needs the call to be without progress:\n%s", name, fail)
		}
	}
}

// A trunk's next address is given the ring time, not the no-progress time: it is the last chance of the call unless the trunk has yet another, and the
// call must not be dropped while a live PSAP works on it.
func TestAMovedAlternateAddressIsGivenTheRingTime(t *testing.T) {
	fail := block(t, mustRender(t, withNoProgress(withAlternate(routedByRules()), 8))["kamailio.cfg"], "failure_route[MEDIA_FAIL] {")
	inOrder(t, fail, "ds_next_dst()", "t_set_fr(300000, 3000);")
	if _, moved, _ := strings.Cut(fail, "ds_next_dst()"); strings.Contains(moved, "t_set_fr(8000, 3000);") {
		t.Errorf("a moved alternate address is given the no-progress time again")
	}
}

// Each move starts the ring time again: the transaction's own lifetime would otherwise end every later destination with the first one's budget.
func TestEachMoveStartsTheLifetimeAgain(t *testing.T) {
	for name, c := range map[string]config.Config{"rules": failingOver(), "alternates": withAlternate(routedByRules())} {
		kam := mustRender(t, withNoProgress(c, 8))["kamailio.cfg"]
		if got := strings.Count(kam, "t_set_max_lifetime(300000, 0);"); got < 1 {
			t.Errorf("%s: a move does not restart the lifetime", name)
		}
		if strings.Contains(mustRender(t, c)["kamailio.cfg"], "t_set_max_lifetime") {
			t.Errorf("%s: the lifetime is touched without the setting", name)
		}
	}
}

// The ring time is restored only for a reply this SBC accepts, and a repeated 100 does not restart the wait.
func TestOnlyAnAcceptedProvisionalReplyRestoresTheRingTime(t *testing.T) {
	kam := mustRender(t, withNoProgress(failingOver(), 8))["kamailio.cfg"]
	reply := block(t, kam, "onreply_route[MEDIA_REPLY] {")
	inOrder(t, reply, "route(HAS_SDP);", "$var(foreign) == 0 && $ft != $tt && $var(multisdp) != 1", "t_set_fr(300000, 0);")
	if !strings.Contains(kam, `modparam("tm", "restart_fr_on_each_reply", 0)`) {
		t.Errorf("a repeated 100 Trying restarts the wait")
	}
	if strings.Contains(mustRender(t, failingOver())["kamailio.cfg"], "restart_fr_on_each_reply") {
		t.Errorf("the timer is touched without the setting")
	}
}

// Every move starts the ring time again, so the early dialog and the call slot must outlast the most the moves can add: the destinations of a rule, each
// with the limit, a second time for the address before a name moved, and each of the alternates of a trunk with its 3 s.
func TestTheEarlyDialogAndTheSlotOutlastTheMoves(t *testing.T) {
	const extra = config.MaxEmergencyChain * (20 + 20 + config.MaxAlternates*3) // seconds, at the most the setting allows
	kam := mustRender(t, withNoProgress(failingOver(), 20))["kamailio.cfg"]
	for _, want := range []string{
		`modparam("dialog", "early_timeout", ` + strconv.Itoa(300+60+extra) + `)`,
		"$shtex(calls=>$var(ckey)) = " + strconv.Itoa(300+120+extra) + ";",
	} {
		if !strings.Contains(kam, want) {
			t.Errorf("no %q", want)
		}
	}
	if !strings.Contains(mustRender(t, failingOver())["kamailio.cfg"], `"early_timeout", 360)`) {
		t.Errorf("the early dialog changes without the setting")
	}
}

// A provisional reply pins the call to its destination only when this SBC accepts it, as it restores the ring time only then: a refused 180 must not
// leave the call pinned and short of time.
func TestAReplyIsNoSignOfLifeUnlessAccepted(t *testing.T) {
	reply := block(t, mustRender(t, withNoProgress(failingOver(), 8))["kamailio.cfg"], "onreply_route[MEDIA_REPLY] {")
	i, j := strings.Index(reply, `$dlg_var(progress) = "1";`), strings.Index(reply, "route(HAS_SDP);")
	if i < 0 || j < 0 || i < j {
		t.Errorf("the call is pinned before the reply is checked (progress at %d, checks at %d)", i, j)
	}
	if !strings.Contains(reply, "$var(foreign) == 0 && $ft != $tt && $var(multisdp) != 1") {
		t.Errorf("no guard")
	}
	// without the setting the order is what it was
	old := block(t, mustRender(t, failingOver())["kamailio.cfg"], "onreply_route[MEDIA_REPLY] {")
	if a, b := strings.Index(old, `$dlg_var(progress) = "1";`), strings.Index(old, "route(HAS_SDP);"); a < 0 || a > b {
		t.Errorf("the order changed without the setting")
	}
}
