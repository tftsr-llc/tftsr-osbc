// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// withAlternates is base() with two backup addresses on carrier-a.
func withAlternates() config.Config {
	c := base()
	c.Trunks[0].Alternates = []config.Alternate{{Host: "203.0.113.6", Port: 5060}, {Host: "203.0.113.7", Port: 5062}}
	return c
}

func TestAnAlternateAddressIsListedForTheDispatcherInOrder(t *testing.T) {
	f := mustRender(t, withAlternates())
	list, ok := f["dispatcher.list"]
	if !ok {
		t.Fatal("no dispatcher.list for a trunk with alternates")
	}
	want := []string{
		"1 sip:203.0.113.5:5060;transport=udp 8 100 rweight=1\n",
		"1 sip:203.0.113.6:5060;transport=udp 8 99 rweight=1\n",
		"1 sip:203.0.113.7:5062;transport=udp 8 98 rweight=1\n",
	}
	for _, w := range want {
		if !strings.Contains(list, w) {
			t.Errorf("dispatcher.list lacks %q:\n%s", w, list)
		}
	}
	if strings.Contains(list, "pbx") || strings.Contains(list, "5070") {
		t.Errorf("a trunk without alternates is in the list:\n%s", list)
	}
}

func TestTheDispatcherIsConfiguredToProbeAndFailOver(t *testing.T) {
	k := mustRender(t, withAlternates())["kamailio.cfg"]
	for _, want := range []string{
		`loadmodule "dispatcher.so"`,
		`modparam("dispatcher", "list_file", "/etc/kamailio/dispatcher.list")`,
		`modparam("dispatcher", "flags", 2)`,
		`modparam("rtimer", "exec", "timer=dsprobe;route=DSPROBE;")`,
		`loadmodule "uac.so"`,
	} {
		if !strings.Contains(k, want) {
			t.Errorf("kamailio.cfg lacks %q", want)
		}
	}
}

func TestNothingOfTheDispatcherWithoutAlternates(t *testing.T) {
	f := mustRender(t, base())
	if _, ok := f["dispatcher.list"]; ok {
		t.Error("dispatcher.list without alternates")
	}
	all := f["kamailio.cfg"] + f["routes.cfg"]
	for _, s := range []string{"dispatcher", "ds_select_dst", "ds_next_dst"} {
		if strings.Contains(all, s) {
			t.Errorf("%q appears without alternates", s)
		}
	}
}

func TestACallToATrunkWithAlternatesIsSentToTheFirstAddressThatIsUp(t *testing.T) {
	f := mustRender(t, withAlternates())
	r := f["routes.cfg"]
	block := between(r, `$var(trunkid) = "carrier-a"`, "\n\t\treturn;\n\t}\n")
	for _, want := range []string{`ds_select_dst("1", "8")`, "$var(failover) = 1;", `sl_send_reply("503"`} {
		if !strings.Contains(block, want) {
			t.Errorf("the route to carrier-a lacks %q:\n%s", want, block)
		}
	}
	// the Request-URI names the address that was chosen
	if !strings.Contains(block, "route(ALT_RURI);") || !strings.Contains(f["kamailio.cfg"], `$ru = "sip:" + $rU + "@" + $dd + ":" + $dp;`) {
		t.Errorf("the Request-URI is not set from the chosen address:\n%s", block)
	}
}

func TestAFailedAttemptMovesOnToTheNextAddress(t *testing.T) {
	f := mustRender(t, withAlternates())
	k := f["kamailio.cfg"] + f["routes.cfg"]
	fail := between(k, "failure_route[MEDIA_FAIL] {", "\n}\n")
	for _, want := range []string{"ds_next_dst()", `t_check_status("408|503")`, "t_branch_timeout()", "!t_is_canceled()", "if ($var(sockok) == 1 && t_relay()) {", "$dlg_var(to_trunk) = $du;", `$dlg_var(progress) == $null`, "t_set_fr("} {
		if !strings.Contains(fail, want) {
			t.Errorf("the failure route lacks %q:\n%s", want, fail)
		}
	}
	// a retry must not release the call slot or the media: that is the cleanup of a call that failed for good
	if i, j := strings.Index(fail, "t_relay()"), strings.Index(fail, "rtpengine_delete()"); i < 0 || j < 0 || i > j {
		t.Errorf("the retry must come before the cleanup:\n%s", fail)
	}
}

func TestAllAddressesOfATrunkAreItsSources(t *testing.T) {
	r := mustRender(t, withAlternates())["kamailio.cfg"] + mustRender(t, withAlternates())["routes.cfg"]
	for _, ip := range []string{"203.0.113.6", "203.0.113.7"} {
		if !strings.Contains(r, `$si == "`+ip+`"`) && !strings.Contains(r, `"`+ip+`"`) {
			t.Errorf("%s is not trusted as the trunk's source", ip)
		}
	}
}

// The first answer's provisional replies are remembered, so a call that rang is not sent to another address, and the global
// timers are not changed for every other trunk.
func TestARingingCallIsNotSentToAnotherAddressAndTheGlobalTimerIsLeftAlone(t *testing.T) {
	f := mustRender(t, withAlternates())
	all := f["kamailio.cfg"] + f["routes.cfg"]
	if !strings.Contains(all, `$dlg_var(progress) = "1";`) {
		t.Error("a provisional reply (not 100) must be remembered for the call")
	}
	if strings.Contains(all, `"fr_timer"`) {
		t.Error("fr_timer is set for the whole SBC: only the failover trunk's INVITE should get a short first-reply timer (t_set_fr)")
	}
	if !strings.Contains(f["routes.cfg"], "t_set_fr(0, 3000)") && !strings.Contains(all, "t_set_fr(0, 3000)") {
		t.Error("the first attempt's wait for any reply is not shortened")
	}
}

// A probe that gets no answer by the next tick counts as a miss; any answer but a local timeout shows the address is alive.
func TestAProbeWithoutAnAnswerByTheNextTickIsAMissAndAnyAnswerIsAlive(t *testing.T) {
	r := mustRender(t, withAlternates())["routes.cfg"]
	for _, want := range []string{`$sht(dspend=>$var(dsk)) != $null`, "route(DSMISS);", "$rs == 408", "route[DSMISS]"} {
		if !strings.Contains(r, want) {
			t.Errorf("routes.cfg lacks %q", want)
		}
	}
	if strings.Contains(r, "$rs == 200") {
		t.Error("only a 200 counts as an answer: a trunk that answers an OPTIONS with 404 or 405 is alive")
	}
	// the down state is sent at every tick that finds two misses, not only the first time (the module's state can be reset)
	i := strings.Index(r, "route[DSMISS] {")
	miss := r[i:]
	if j := strings.Index(miss, "\n}\n"); j > 0 {
		miss = miss[:j]
	}
	if k := strings.Index(miss, "dsdown=>$var(dsk)) == $null) {"); k >= 0 {
		inner := miss[k:]
		if e := strings.Index(inner, "}"); e > 0 {
			inner = inner[:e]
		}
		if strings.Contains(inner, "DSSET") {
			t.Errorf("set_state must not be gated by the table:\n%s", miss)
		}
	}
}

// The distribution of a trunk with alternates is the algorithm of its dispatcher call, and the weights are in the address list.
func TestTheDistributionChoosesTheAlgorithmAndTheWeightsAreListed(t *testing.T) {
	for dist, alg := range map[string]string{"": "8", "failover": "8", "round_robin": "4", "weighted": "11", "random": "6"} {
		c := withAlternates()
		c.Trunks[0].Distribution = dist
		weights := []string{"1", "1", "1"}
		if dist == "weighted" {
			c.Trunks[0].Weight = 5
			c.Trunks[0].Alternates[0].Weight = 100
			c.Trunks[0].Alternates[1].Weight = 10
			weights = []string{"5", "100", "10"}
		}
		f := mustRender(t, c)
		if want := `ds_select_dst("1", "` + alg + `")`; !strings.Contains(f["routes.cfg"], want) {
			t.Errorf("%q: the call lacks %s:\n%s", dist, want, f["routes.cfg"])
		}
		for i, want := range []string{"1 sip:203.0.113.5:5060;transport=udp 8 100 rweight=", "1 sip:203.0.113.6:5060;transport=udp 8 99 rweight=", "1 sip:203.0.113.7:5062;transport=udp 8 98 rweight="} {
			if !strings.Contains(f["dispatcher.list"], want+weights[i]+"\n") {
				t.Errorf("%q: the list lacks %q:\n%s", dist, want+weights[i], f["dispatcher.list"])
			}
		}
	}
}

// An emergency call goes to the first address that is up whatever the trunk's distribution is: a PSAP's preferred path is not shared out by
// weight or by chance. Other calls follow the distribution.
func TestAnEmergencyCallKeepsToTheFirstAddressThatIsUp(t *testing.T) {
	c := withAlternates()
	c.Trunks[0].Distribution = "weighted"
	c.Trunks[0].Weight = 3
	c.Trunks[0].Alternates[0].Weight = 1
	c.Trunks[0].Alternates[1].Weight = 1
	blk := between(mustRender(t, c)["routes.cfg"], `if ($var(rt) =~ "^carrier-a$") {`, "\n\t\treturn;\n\t}\n")
	for _, want := range []string{"if (isflagset(2) || $var(retx) == 1) {", `ds_select_dst("1", "8")`, `ds_select_dst("1", "11")`} {
		if !strings.Contains(blk, want) {
			t.Errorf("the trunk's block lacks %q:\n%s", want, blk)
		}
	}
	if i, j := strings.Index(blk, `ds_select_dst("1", "8")`), strings.Index(blk, `ds_select_dst("1", "11")`); i < 0 || j < 0 || i > j {
		t.Errorf("the emergency selection must come first:\n%s", blk)
	}
	// a trunk that already fails over has nothing to add
	d := withAlternates()
	if strings.Contains(between(mustRender(t, d)["routes.cfg"], `if ($var(rt) =~ "^carrier-a$") {`, "\n\t\treturn;\n\t}\n"), "$var(dsok)") {
		t.Error("a trunk in failover mode selects twice for nothing")
	}
}
