// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"strconv"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

const maintHeader = "id(int,auto) key_name(string) key_type(int) value_type(int) key_value(string) expires(int)\n"

func TestTheMaintenanceTableSaysWhetherTheSBCIsQuiesced(t *testing.T) {
	got, err := MaintenanceTable(0)
	if err != nil || got != maintHeader {
		t.Errorf("not quiesced: %q, %v", got, err)
	}
	for _, code := range []int{480, 486, 488, 500, 502, 503, 504} {
		got, err := MaintenanceTable(code)
		want := maintHeader + "1:code:0:0:" + strconv.Itoa(code) + ":0\n"
		if err != nil || got != want {
			t.Errorf("code %d: %q, %v", code, got, err)
		}
	}
}

func TestTheMaintenanceTableTakesOnlyTheAllowedCodes(t *testing.T) {
	for _, code := range []int{-1, 200, 302, 401, 407, 404, 600, 603, 999} {
		if got, err := MaintenanceTable(code); err == nil || got != "" {
			t.Errorf("code %d was taken: %q, %v", code, got, err)
		}
	}
}

func TestTheConfigurationReadsTheMaintenanceTable(t *testing.T) {
	c := base()
	c.Routes = nil // the table is needed with no routes too
	f := mustRender(t, c)
	cfg := f["kamailio.cfg"]
	for _, want := range []string{
		`modparam("htable", "db_url", "text://` + RoutesDBDir + `")`,
		`modparam("htable", "htable", "maint=>size=2;dbmode=0;dbtable=osbc_maint;")`,
		`loadmodule "db_text.so"`,
	} {
		if !strings.Contains(cfg, want) {
			t.Errorf("kamailio.cfg lacks %s", want)
		}
	}
	if f["maint.dbtext"] != maintHeader {
		t.Errorf("the first table must not quiesce: %q", f["maint.dbtext"])
	}
}

// OPTIONS and new calls are refused; a call that is up is not looked at.
func TestAQuiescedSBCRefusesOptionsAndNewCallsOnly(t *testing.T) {
	all := mustRender(t, base())
	cfg := all["kamailio.cfg"] + all["routes.cfg"]
	if n := strings.Count(cfg, "route(MAINT);"); n != 2 {
		t.Fatalf("route(MAINT) is called %d times, want 2 (OPTIONS and the initial INVITE)", n)
	}
	options := strings.Index(cfg, `if (is_method("OPTIONS") && uri == myself && $rU == $null) {`)
	totag := options + strings.Index(cfg[options:], "if (has_totag()) {")
	first := strings.Index(cfg, "route(MAINT);")
	second := strings.LastIndex(cfg, "route(MAINT);")
	dispatch := strings.Index(cfg, "route(DISPATCH);")
	slot := strings.Index(cfg, "sht_lock(\"calls=>$var(ckey)\");")
	if options >= first || first >= totag {
		t.Error("OPTIONS must be refused before it is answered 200")
	}
	taken := strings.Index(cfg, "$sht(calls=>$var(ckey)) = $via0(branch);")
	// after the check that absorbs a retransmission of a call already admitted, before the slot is taken
	absorbed := strings.Index(cfg, "if ($sht(calls=>$var(ckey)) == $via0(branch)) {")
	if dispatch >= second || slot >= second || absorbed >= second || second >= taken {
		t.Error("a new call must be refused after routing and the retransmission check, and before any call state exists")
	}
}

// A refusal is counted as one, and an emergency call a quiesced SBC refuses is not counted as admitted.
func TestAQuiesceRefusalIsCounted(t *testing.T) {
	c := base()
	c.Emergency = &config.Emergency{Numbers: []string{"911"}}
	all := mustRender(t, c)
	cfg := all["kamailio.cfg"] + all["routes.cfg"]
	if !strings.Contains(cfg, `$var(sk) = "maint_refused";`) {
		t.Error("no counter of refusals")
	}
	admitted := strings.Index(cfg, `$var(sk) = "emergency_admitted";`)
	if admitted < 0 || !strings.Contains(cfg[admitted-80:admitted], `if ($sht(maint=>code) == $null) {`) {
		t.Error("an emergency call is counted as admitted while quiesced")
	}
}

func TestOnlyAWholeTableIsAGoodState(t *testing.T) {
	for _, code := range append([]int{0}, DrainCodes...) {
		tbl, err := MaintenanceTable(code)
		if err != nil || !ValidMaintenanceTable(tbl) {
			t.Errorf("code %d: %q %v", code, tbl, err)
		}
	}
	for _, bad := range []string{"", "1:code:0:0:503:0\n", maintHeader + "1:code:0:0:603:0\n", maintHeader + "1:code:0:0:503:0", maintHeader + "\n\n"} {
		if ValidMaintenanceTable(bad) {
			t.Errorf("%q passed", bad)
		}
	}
}

// The refusal inside the lock must not go on to take the slot if the state was cleared between the two readings of it.
func TestTheRefusalInsideTheSlotLockNeverFallsThrough(t *testing.T) {
	c := base()
	off := false
	c.CDR = &config.CDR{Enabled: &off} // the record of a refusal is put before each answer: this test is of the text without it
	cfg := mustRender(t, c)["kamailio.cfg"]
	if !strings.Contains(cfg, "sht_unlock(\"calls=>$var(ckey)\");\n\t\troute(MAINT);\n\t\tappend_to_reply(\"Retry-After: 1\\r\\n\");\n\t\tsl_send_reply(\"503\", \"Service Unavailable\");\n\t\texit;\n\t}") {
		t.Error("a copy that a resume overtook is not answered")
	}
}
