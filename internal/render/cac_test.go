// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

func withCap() config.Config {
	c := base()
	c.Emergency = &config.Emergency{Numbers: []string{"911"}}
	c.Trunks[0].MaxCalls, c.Trunks[0].EmergencyReserved = 10, 3
	return c
}

func renderEmergency(t *testing.T, c config.Config) Files {
	t.Helper()
	f, err := KamailioFor(c, nenaLicense())
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestACappedTrunkRefusesACallOverItsCapBeforeAnythingIsSent(t *testing.T) {
	f := renderEmergency(t, withCap())
	block := between(f["routes.cfg"], `$var(trunkid) = "carrier-a"`, "\n\t\treturn;\n\t}\n")
	for _, want := range []string{
		`get_profile_size("cap_1", "$var(capn)")`,
		"isflagset(2)",
		"$var(capn) >= 10",          // an emergency call: up to the whole cap
		"$var(capn) >= 7",           // a regular call: the cap less the reserve
		`$var(sk) = "cac_refused";`, // counted
		`$var(sk) = "cac_refused_emergency";`,
		`sl_send_reply("503"`,
	} {
		if !strings.Contains(block, want) {
			t.Errorf("the route to carrier-a lacks %q:\n%s", want, block)
		}
	}
	// the other trunk has no cap
	if strings.Contains(between(f["routes.cfg"], `$var(trunkid) = "pbx"`, "\n\t\treturn;\n\t}\n"), "get_profile_size") {
		t.Error("a trunk without max_calls is checked")
	}
}

func TestACallToACappedTrunkIsCountedForTheLifeOfItsDialog(t *testing.T) {
	f := renderEmergency(t, withCap())
	k := f["kamailio.cfg"] + f["routes.cfg"]
	for _, want := range []string{`modparam("dialog", "profiles_no_value", "licensed;cap_1")`, `set_dlg_profile("cap_1");`, `"stats=>size=`} {
		if !strings.Contains(k, want) {
			t.Errorf("lacks %q", want)
		}
	}
}

func TestNothingOfTheCapWithoutOne(t *testing.T) {
	f := mustRender(t, base())
	k := f["kamailio.cfg"] + f["routes.cfg"]
	for _, s := range []string{`get_profile_size("cap_`, `set_dlg_profile("cap_`, "cap_1", "cac_refused"} {
		if strings.Contains(k, s) {
			t.Errorf("%q appears without a cap", s)
		}
	}
}

func TestACapWithoutAReserveHasOneLimitForEveryCall(t *testing.T) {
	c := base()
	c.Trunks[0].MaxCalls = 5
	f := mustRender(t, c)
	block := between(f["routes.cfg"], `$var(trunkid) = "carrier-a"`, "\n\t\treturn;\n\t}\n")
	if strings.Contains(block, "isflagset(2)") || !strings.Contains(block, "$var(capn) >= 5") {
		t.Errorf("one limit for every call is expected:\n%s", block)
	}
}

// A retransmission of an INVITE the call slot already owns is not judged again (the original was admitted: a 503 to its copy would
// end the caller's transaction while the original is still sent on), and the refusal's log line has the shared budget.
func TestARetransmissionIsNotRefusedByTheCapAndTheRefusalLogIsBudgeted(t *testing.T) {
	f := renderEmergency(t, withCap())
	block := between(f["routes.cfg"], `$var(trunkid) = "carrier-a"`, "\n\t\treturn;\n\t}\n")
	if !strings.Contains(block, "$var(retx) != 1") {
		t.Errorf("the cap is checked for a retransmission:\n%s", block)
	}
	if !strings.Contains(block, "route(LOG_OK_T);") || !strings.Contains(block, "$var(logok) == 1") {
		t.Errorf("the refusal's log line is not budgeted:\n%s", block)
	}
	// with routing rules (every configuration with a trunk has them: the 911 safety net) the retransmission is absorbed in the flood route itself
	if k := f["kamailio.cfg"]; !strings.Contains(k, "$var(retx) = 1;") && !strings.Contains(k, "With routing rules it is absorbed here") {
		t.Error("the flood route does not absorb or mark a retransmission whose slot holds its branch")
	}
}
