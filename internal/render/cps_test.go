// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

func withRate() config.Config {
	c := base()
	c.Emergency = &config.Emergency{Numbers: []string{"911"}}
	c.Trunks[0].MaxCPS, c.Trunks[0].CPSBurst = 2, 3
	return c
}

func TestARateLimitedTrunkRefusesACallWhenItsBucketIsEmptyBeforeAnythingIsSent(t *testing.T) {
	f := renderEmergency(t, withRate())
	block := between(f["routes.cfg"], `$var(trunkid) = "carrier-a"`, "\n\t\treturn;\n\t}\n")
	for _, want := range []string{
		`sht_lock("cps=>tok_1");`,
		"$sht(cps=>tok_1) == $null", // the first use is told from the entry itself (a missing value read into a variable is 0, not null)
		"$sht(cpsts=>ts_1)",         // the time is in a table whose slots the script never locks: one lock, no cycle between workers
		"$var(cpsel) > 3",           // the elapsed time is capped before it is multiplied
		"$var(cpsnow) = $TS;",       // read under the lock (the cached form, $Ts, is stamped when the message was first looked at)
		"* 2",                       // refilled at the rate
		"$var(cpstok) > 3",          // and capped at the burst
		"$var(cpstok) >= 1",         // a call takes one
		`$var(sk) = "cps_refused";`, // counted
		"$var(retx) != 1",           // a retransmission is not judged again
		"route(LOG_OK_T);",          // the log line has the budget of trusted sources
		`sl_send_reply("503"`,
		`sht_unlock("cps=>tok_1");`,
	} {
		if !strings.Contains(block, want) {
			t.Errorf("the route to carrier-a lacks %q:\n%s", want, block)
		}
	}
	if strings.Contains(between(f["routes.cfg"], `$var(trunkid) = "pbx"`, "\n\t\treturn;\n\t}\n"), "cps=>") {
		t.Error("a trunk without max_cps is limited")
	}
	if strings.Contains(block, "cps=>ts_") {
		t.Errorf("the time must not be an entry of the locked table:\n%s", block)
	}
	k := f["kamailio.cfg"]
	for _, want := range []string{`"cps=>size=`, `"cpsts=>size=`, `"stats=>size=`} {
		if !strings.Contains(k, want) {
			t.Errorf("kamailio.cfg lacks %q", want)
		}
	}
}

// An emergency call is never refused by a rate limit (and does not spend a token): a surge of regular calls cannot shut it out.
func TestAnEmergencyCallIsNotRefusedByTheRateLimit(t *testing.T) {
	f := renderEmergency(t, withRate())
	block := between(f["routes.cfg"], `$var(trunkid) = "carrier-a"`, "\n\t\treturn;\n\t}\n")
	i := strings.Index(block, `sht_lock("cps=>tok_1")`)
	if i < 0 {
		t.Fatal("no rate limit")
	}
	if j := strings.LastIndex(block[:i], "if (!isflagset(2) && !isflagset(5)) {"); j < 0 || strings.Contains(block[j:i], "}\n\t\t\t}") {
		t.Errorf("the rate limit is not inside a test that the call is not an emergency call:\n%s", block)
	}
}

func TestWithoutEmergencyClassTheRateLimitHasNoEmergencyTest(t *testing.T) {
	c := base()
	c.Trunks[0].MaxCPS = 4
	f := mustRender(t, c)
	block := between(f["routes.cfg"], `$var(trunkid) = "carrier-a"`, "\n\t\treturn;\n\t}\n")
	if strings.Contains(block, "isflagset(2)") || !strings.Contains(block, "$var(cpstok) > 4") {
		t.Errorf("the burst defaults to the rate:\n%s", block)
	}
}

func TestACapAndARateLimitAreBothAppliedAndTheCapComesFirst(t *testing.T) {
	c := withRate()
	c.Trunks[0].MaxCalls = 10
	f := renderEmergency(t, c)
	block := between(f["routes.cfg"], `$var(trunkid) = "carrier-a"`, "\n\t\treturn;\n\t}\n")
	a, b := strings.Index(block, "get_profile_size"), strings.Index(block, `sht_lock("cps=>tok_1")`)
	if a < 0 || b < 0 || a > b {
		t.Errorf("a call refused by the cap must not spend a token: cap at %d, rate at %d", a, b)
	}
	if !strings.Contains(f["kamailio.cfg"]+f["routes.cfg"], `"profiles_no_value", "licensed;cap_1"`) {
		t.Error("the cap lost its profile")
	}
}

func TestNothingOfTheRateLimitWithoutOne(t *testing.T) {
	f := mustRender(t, base())
	k := f["kamailio.cfg"] + f["routes.cfg"]
	for _, s := range []string{"cps=>", "cps_refused", "$var(cpstok)"} {
		if strings.Contains(k, s) {
			t.Errorf("%q appears without a rate limit", s)
		}
	}
}

func TestRateLimitedTrunksHaveTheirOwnBuckets(t *testing.T) {
	c := withRate()
	c.Trunks = append(c.Trunks, config.Trunk{Name: "zeta", Host: "203.0.113.9", Port: 5060, Transport: "udp", MaxCPS: 1})
	c.Routes = append(c.Routes, config.Route{Name: "z", Prefix: "7", Trunk: "zeta"})
	f := renderEmergency(t, c)
	a := between(f["routes.cfg"], `$var(trunkid) = "carrier-a"`, "\n\t\treturn;\n\t}\n")
	z := between(f["routes.cfg"], `$var(trunkid) = "zeta"`, "\n\t\treturn;\n\t}\n")
	if !strings.Contains(a, "cps=>tok_1") || strings.Contains(a, "tok_2") || !strings.Contains(z, "cps=>tok_2") || strings.Contains(z, "tok_1") {
		t.Errorf("the buckets are not separate:\n%s\n%s", a, z)
	}
}

// $var keeps its value from one message to the next in a worker: the flag that marks a retransmission is reset at the start of every message.
func TestTheRetransmissionFlagIsResetForEveryMessage(t *testing.T) {
	for name, c := range map[string]config.Config{"rate limit": withRate(), "cap": withCap()} {
		f := renderEmergency(t, c)
		k := f["kamailio.cfg"]
		i := strings.Index(k, "route[FLOOD] {")
		j := strings.Index(k[i:], "$var(retx) = 0;")
		if i < 0 || j < 0 || j > 600 {
			t.Errorf("%s: the flag is not reset at the start of route[FLOOD]", name)
		}
	}
	if strings.Contains(mustRender(t, base())["kamailio.cfg"], "$var(retx)") {
		t.Error("the flag appears without a cap or a rate limit")
	}
}
