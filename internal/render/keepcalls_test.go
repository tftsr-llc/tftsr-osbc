// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/keepcalls"
	"github.com/tftsr-llc/tftsr-osbc/internal/license"
)

// Everything the script keeps of an answered call is made again: without one of these tables a call that came back is missing from the list of calls and from the pair's
// copy, is not reported when it is long, cannot be named by a transfer, or is recorded with unknown codecs.
func TestTheStateOfAnAnsweredCallIsMadeAgain(t *testing.T) {
	c := siprecRenderConfig()
	c.CDR = &config.CDR{}
	c.Trunks[0].Record = true
	c.Trunks[0].Refer = config.ReferPass
	f, err := KamailioFor(c, licenseWith(license.FeatureNENA, license.FeatureSIPREC))
	if err != nil {
		t.Fatal(err)
	}
	s := f["kamailio.cfg"]
	plan, err := keepcalls.ReadPlan(s)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"up", "age", "longc", "live", "src", "xdlg", "recc", "recq"} {
		if !slices.Contains(plan.Tables(), name) {
			t.Errorf("%s is not made", name)
		}
	}
	for _, name := range plan.Tables() {
		mode := "0"
		if name == keepcalls.ExpectTable { // written back when the service ends (watch writes it for a kill)
			mode = "1"
		}
		if !strings.Contains(s, "dbmode="+mode+";dbtable=../../../run/osbc-calls/"+name+";") {
			t.Errorf("%s is not read", name)
		}
	}
	if !slices.Equal(plan.CallState, []string{"trunk_id", "trunk_dyn", "to_trunk", "trunk_ip", "", "", "", "", "msflags", "smode", "cflags", "codecs", "media", "m_tag", "", ""}) {
		t.Errorf("the places of an entry of up: %q", plan.CallState)
	}
	if !plan.Refer || plan.MaxCall != config.DefaultMaxCallSeconds {
		t.Errorf("%+v", plan)
	}
}

func TestTheScriptReadsTheCallsThatWereKept(t *testing.T) {
	c := emergencyConfig()
	c.Trunks[0].MaxCalls = 5
	c.CDR = &config.CDR{}
	f, err := KamailioFor(c, nenaLicense())
	if err != nil {
		t.Fatal(err)
	}
	s := f["kamailio.cfg"]
	plan, err := keepcalls.ReadPlan(s)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(plan.Tables(), "cdrl") {
		t.Error("the records of the calls that come back are not whole")
	}
	for _, r := range plan.Rows { // a variable that the script does not set would leave its table empty without a word
		if !strings.Contains(s, "$dlg_var("+r.Var+") = ") {
			t.Errorf("%+v is of a variable the script does not set", r)
		}
	}
	if len(plan.Trunks) != 1 || plan.Licensed != licenseProfile {
		t.Errorf("%+v", plan)
	}
	// every table the plan names is read by the script, and no other of that folder: a table that is not there keeps the service from starting
	for _, name := range plan.Tables() {
		if !strings.Contains(s, "dbmode=0;dbtable=../../../run/osbc-calls/"+name+";") {
			t.Errorf("%s is not read", name)
		}
	}
	if n := strings.Count(s, "/run/osbc-calls/"); n != len(plan.Tables()) {
		t.Errorf("%d tables are read, %d are made", n, len(plan.Tables()))
	}
	for _, want := range []string{`"db_mode", 3)`, `"db_url", "text:///run/osbc-calls")`, `"db_fetch_rows", 0)`} {
		if !strings.Contains(s, `modparam("dialog", `+want) {
			t.Errorf("no %s", want)
		}
	}
	// the dialogs are written when the modules end, in the reverse order of this
	if strings.Index(s, `loadmodule "db_text.so"`) > strings.Index(s, `loadmodule "dialog.so"`) {
		t.Error("the text database ends before the dialogs are written")
	}
}

// db_text gives no more than so many rows of a table, and says nothing of the rest: the rows of the largest set there can be (keepcalls.maxRows, 370,000) fit.
func TestNoRowOfTheTablesOfTheCallsIsLeftOut(t *testing.T) {
	m := regexp.MustCompile(`modparam\("db_text", "max_result_rows", (\d+)\)`).FindStringSubmatch(mustRender(t, base())["kamailio.cfg"])
	if m == nil {
		t.Fatal("no limit, so the module's own of 100,000")
	}
	if n, _ := strconv.Atoi(m[1]); n < 1_000_000 {
		t.Errorf("%d rows", n)
	}
}

// Before a restart new calls are refused, a call to 911 never: the statement stands after those that let an emergency call leave the route.
func TestACallTo911IsNeverRefusedBeforeARestart(t *testing.T) {
	f, err := KamailioFor(emergencyConfig(), nenaLicense())
	if err != nil {
		t.Fatal(err)
	}
	_, flood, _ := strings.Cut(f["kamailio.cfg"], "\nroute[FLOOD] {")
	flood, _, _ = strings.Cut(flood, "\n}\n")
	gate := strings.Index(flood, "$sht(restart=>soon)")
	if gate < 0 || strings.Count(f["kamailio.cfg"], "$sht(restart=>soon)") != 1 {
		t.Fatal("no gate, or more than one")
	}
	if last := strings.LastIndex(flood[:gate], "setflag(5)"); last < 0 || strings.Index(flood, "setflag(2)") > gate {
		t.Error("the gate stands before the emergency class")
	}
	// it is forgotten when the service does not restart after all, and not before the wait is over
	if want := fmt.Sprintf(`"restart=>size=1;autoexpire=%d;"`, int(keepcalls.RefuseFor.Seconds())); !strings.Contains(f["kamailio.cfg"], want) || keepcalls.RefuseFor <= keepcalls.LongestWait {
		t.Errorf("no %s", want)
	}
}

// A 911 center's transfer of a call is urgent whether or not it is to an emergency number (xemg): a restart that waits does not refuse it.
func TestATransferCallOfA911CenterIsNeverRefusedBeforeARestart(t *testing.T) {
	c := emergencyConfig()
	c.Trunks[0].PSAP, c.Trunks[0].Refer = true, config.ReferPass
	for name, want := range map[string]bool{"a 911 center": true, "no 911 center": false} {
		c.Trunks[0].PSAP = want
		f, err := KamailioFor(c, nenaLicense())
		if err != nil {
			t.Fatal(err)
		}
		line := grepLine(f["kamailio.cfg"], "$sht(restart=>soon)")
		if strings.Contains(line, "!isflagset(8)") != want {
			t.Errorf("%s: %s", name, line)
		}
	}
}

// Kamailio does not parse an empty route block: the commit would be refused. A TLS trunk that is known only by a name gives the script no address to compare with.
func TestTheScriptHasNoEmptyRouteWhateverTheTLSTrunks(t *testing.T) {
	empty := regexp.MustCompile(`(?m)^(?:\w+_)?route\[[^\]]*\] \{\n(?:\s*(?:#.*)?\n)*\}`)
	byAddress := withTLS()
	byAddress.Trunks[1].Host = "203.0.113.9"
	for name, c := range map[string]config.Config{"by name": withTLS(), "by address": byAddress, "none": base()} {
		for file, text := range mustRender(t, c) {
			if m := empty.FindString(text); m != "" {
				t.Errorf("%s: %s has an empty route:\n%s", name, file, m)
			}
		}
	}
}

// db_text reads a field into a buffer of this size, and one that fills it keeps the whole table from loading.
func TestTheReadBufferOfTheTablesHoldsEveryFieldThatIsKept(t *testing.T) {
	f, err := KamailioFor(emergencyConfig(), nenaLicense())
	if err != nil {
		t.Fatal(err)
	}
	if want := fmt.Sprintf(`modparam("db_text", "file_buffer_size", %d)`, keepcalls.ReadBuffer); !strings.Contains(f["kamailio.cfg"], want) {
		t.Errorf("no %s", want)
	}
}

// A call that is brought back changes its media, or is transferred, only between addresses the configuration that runs still trusts. Its ACK and BYE are not asked about.
func TestARestoredCallChangesOnlyBetweenTrustedAddresses(t *testing.T) {
	c := emergencyConfig()
	c.Trunks[0].MediaSource = config.MediaSourceSignalled
	f, err := KamailioFor(c, nenaLicense())
	if err != nil {
		t.Fatal(err)
	}
	s := f["kamailio.cfg"]
	plan, err := keepcalls.ReadPlan(s)
	if err != nil {
		t.Fatal(err)
	}
	s += f["routes.cfg"]
	if len(plan.All) != len(c.Trunks) || plan.All[0].Name != c.Trunks[0].Name || plan.All[0].Media != config.MediaSourceFlags(config.MediaSourceSignalled) {
		t.Errorf("%+v", plan.All)
	}
	for _, want := range []string{
		`if ($dlg_var(kept) == "1" && (is_method("INVITE|REFER") || (is_method("UPDATE") && has_body()))) {`,
		`sl_send_reply("488", "Not Acceptable Here");`,
		"route[KEPT_TRUST] {", "route[ADDR_TRUSTED] {", "$sht(trusted=>$var(was))", "$si == $dlg_var(was_ip)", `$dlg_var(kdest) != "ok"`, `$dlg_var(kdest) == "gone"`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("no %s", want)
		}
	}
}

// The plan says where each trunk sends its calls: its host, whatever its sources are, and its alternates.
func TestThePlanSaysWhereEachTrunkSends(t *testing.T) {
	trunk := config.Trunk{Host: "PBX.Example", Sources: []string{"192.0.2.99"}, Alternates: []config.Alternate{{Host: "192.0.2.11", Port: 5060}}}
	if got := destsOf(config.Config{}, trunk); !slices.Equal(got, []string{"pbx.example", "192.0.2.11"}) {
		t.Errorf("%v", got)
	}
}
