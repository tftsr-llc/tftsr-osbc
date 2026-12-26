// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// cdrRoute is the body of a route of the main file.
func cdrRoute(t *testing.T, f Files, name string) string {
	t.Helper()
	_, after, ok := strings.Cut(f["kamailio.cfg"], "\nroute["+name+"] {\n")
	if !ok {
		t.Fatalf("no route[%s]", name)
	}
	body, _, ok := strings.Cut(after, "\n}\n")
	if !ok {
		t.Fatalf("route[%s] does not end", name)
	}
	return body
}

func eventBody(t *testing.T, f Files, name string) string {
	t.Helper()
	_, after, ok := strings.Cut(f["kamailio.cfg"], "\n"+name+" {\n")
	if !ok {
		t.Fatalf("no %s", name)
	}
	body, _, _ := strings.Cut(after, "\n}\n")
	return body
}

func TestNoRecordsWhenSwitchedOff(t *testing.T) {
	c := base()
	off := false
	c.CDR = &config.CDR{Enabled: &off}
	f := mustRender(t, c)
	for _, n := range []string{"kamailio.cfg", "routes.cfg"} {
		if strings.Contains(f[n], "CDR_") || strings.Contains(f[n], "cdrq") {
			t.Errorf("%s has records while they are off", n)
		}
	}
	if _, ok := f[CDRConfigFile]; !ok {
		t.Error("the service is not told that records are off")
	}
}

func TestRecordsAreOnWithoutASection(t *testing.T) {
	f := mustRender(t, base())
	for _, want := range []string{"cdrq0=>", "cdrdone=>", "cdrrate=>", "cdrl=>", "route[CDR_ENTRY]", "route[CDR_PUT]", "route[CDR_START]", "route[CDR_SL]", "route[CDR_ANSWER]", "route[CDR_FAIL]", "route[CDR_END]", "route[CDR_LOCAL]"} {
		if !strings.Contains(f["kamailio.cfg"], want) {
			t.Errorf("no %q", want)
		}
	}
	if _, ok := f[CDRConfigFile]; ok {
		t.Error("a file for the service without a section: the service has its defaults")
	}
}

func TestTheRecordHooksAreWhereTheCallPassesThrough(t *testing.T) {
	c := base()
	c.Emergency = &config.Emergency{}
	f := mustRender(t, c)
	main := f["kamailio.cfg"]
	rr := main[strings.Index(main, "request_route {"):]
	if i, j := strings.Index(rr, "route(CDR_ENTRY);"), strings.Index(rr, "route(FLOOD);"); i < 0 || i > j {
		t.Errorf("the marks of the INVITE are set at %d, after the first look at the packet at %d", i, j)
	}
	if i, j := strings.Index(rr, "dlg_manage()"), strings.Index(rr, "route(CDR_START);"); i < 0 || j < i {
		t.Errorf("the record of the dialog starts at %d, before the dialog at %d", j, i)
	}
	for ev, route := range map[string]string{"event_route[dialog:start]": "CDR_ANSWER", "event_route[dialog:end]": "CDR_END", "event_route[dialog:failed]": "CDR_FAIL", "event_route[tm:local-request]": "CDR_LOCAL"} {
		if !strings.Contains(eventBody(t, f, ev), "route("+route+");") {
			t.Errorf("%s does not call %s", ev, route)
		}
	}
	if !strings.Contains(main[strings.Index(main, "failure_route[MEDIA_FAIL]"):], "route(CDR_FAILSET);") {
		t.Error("the failure of a call is not kept for its record")
	}
	if !strings.Contains(main[strings.Index(main, "onreply_route[MEDIA_REPLY]"):], "route(CDR_RING);") {
		t.Error("the ring time is not kept")
	}
	if !strings.Contains(cdrRoute(t, f, "ENDCALL"), "route(CDR_ENDCALL);") {
		t.Error("a call the SBC ends for a refused answer is not marked")
	}
	if !strings.Contains(cdrRoute(t, f, "EMERGENCY"), `$var(cdr_emk) = "resource-priority"`) || !strings.Contains(cdrRoute(t, f, "EMERGENCY"), `$var(cdr_emk) = "uri"`) {
		t.Error("the emergency markers are not kept")
	}
}

// Every answer the script gives to an INVITE passes the record of a refusal first: the rule is on the text of both files, so a new refusal cannot be added without it.
func TestEveryAnswerOfTheScriptPassesTheRecordOfARefusal(t *testing.T) {
	c := base()
	c.LoST = nil
	f := mustRender(t, c)
	re := regexp.MustCompile(`(?m)^([ \t]*)(sl_send_reply\(|sl_reply_error\(\))`)
	for _, name := range []string{"kamailio.cfg", "routes.cfg"} {
		lines := strings.Split(f[name], "\n")
		n := 0
		for i, l := range lines {
			if !re.MatchString(l) {
				continue
			}
			n++
			if i < 1 || strings.TrimSpace(lines[i-1]) != "route(CDR_SL);" {
				t.Errorf("%s:%d: %s is not preceded by the record of a refusal", name, i+1, strings.TrimSpace(l))
			}
		}
		if n == 0 {
			t.Errorf("%s has no answer to look at", name)
		}
	}
}

func TestEveryRouteTheRecordsCallIsDefined(t *testing.T) {
	f := mustRender(t, base())
	all := f["kamailio.cfg"] + f["routes.cfg"]
	for _, m := range regexp.MustCompile(`route\((CDR_[A-Z0-9]+)\)`).FindAllStringSubmatch(all, -1) {
		if !strings.Contains(all, "route["+m[1]+"] {") {
			t.Errorf("route(%s) is not defined", m[1])
		}
	}
	if strings.Count(f["kamailio.cfg"], "{") != strings.Count(f["kamailio.cfg"], "}") {
		t.Error("the braces of the script do not balance")
	}
}

// A header can hold anything: what goes into the value of the queue is a number, an address of the packet, a word of this file, or hexadecimal made by route[CDR_HEX*].
func TestNothingFromTheNetworkReachesTheQueueExceptAsHexadecimal(t *testing.T) {
	f := mustRender(t, base())
	untrusted := regexp.MustCompile(`\$(ci|fU|rU|ru|ft|tt|hdr\(|var\(cdr_r\)|var\(cdr_du\)|var\(cdr_out\)|var\(cdr_oru\)|var\(cdr_ing\)|dlg_var\(cdr_rs\)|dlg_var\(to_trunk\)|dlg_var\(trunk_id\))`)
	for _, n := range []string{"CDR_HEAD", "CDR_SFX", "CDR_UNANSWERED", "CDR_ANSWER", "CDR_ANSEND", "CDR_FAIL", "CDR_SL", "CDR_KNOWN", "CDR_FIND"} {
		for i, l := range strings.Split(cdrRoute(t, f, n), "\n") {
			l = strings.TrimSpace(l)
			if strings.HasPrefix(l, "#") || !strings.Contains(l, "=") {
				continue
			}
			lhs, rhs, _ := strings.Cut(l, "=")
			lhs = strings.TrimSpace(lhs)
			feeds := strings.HasPrefix(lhs, "$var(cdr_h)") || lhs == "$var(cdr_val)" || lhs == "$var(cdr_sfx)" || strings.HasPrefix(lhs, "$sht(cdrq") || strings.HasPrefix(lhs, "$sht(cdrl") || lhs == "$var(cdr_p)" || lhs == "$dlg_var(cdr_v)"
			if feeds && untrusted.MatchString(rhs) {
				t.Errorf("route[%s] line %d puts text from the network into the record as it is: %s", n, i+1, l)
			}
		}
	}
	// the cuts and the encoding
	for _, want := range []string{"CDR_HEX64", "CDR_HEX96", "CDR_HEX128"} {
		body := cdrRoute(t, f, want)
		if !strings.Contains(body, "s.substr,0,") || !strings.Contains(body, "s.encode.hexa") {
			t.Errorf("route[%s] does not cut and encode:\n%s", want, body)
		}
	}
}

func TestTheStatusOfARefusalIsCheckedBeforeItIsUsed(t *testing.T) {
	f := mustRender(t, base())
	if !strings.Contains(cdrRoute(t, f, "CDR_SL"), `"^[3-6][0-9][0-9]$"`) || !strings.Contains(cdrRoute(t, f, "CDR_FAILSET"), `"^[3-6][0-9][0-9]$"`) {
		t.Error("a status is used as it came")
	}
}

func TestTheQueueIsBoundedAndRateLimited(t *testing.T) {
	f := mustRender(t, base())
	if !strings.Contains(f["kamailio.cfg"], `"cdrq0=>size=11;autoexpire=120;"`) {
		t.Error("the queue has no lifetime")
	}
	body := cdrRoute(t, f, "CDR_PUT")
	pm := regexp.MustCompile(`cdrdone=>size=12;autoexpire=([0-9]+);`).FindStringSubmatch(f["kamailio.cfg"])
	done, _ := strconv.Atoi(pm[1])
	pl := cdrPlanFor(config.DefaultSharedMemory, done-120)
	for _, want := range []string{fmt.Sprintf("$var(cdr_cap) = %d;", pl.Trust), fmt.Sprintf("$var(cdr_cap) = %d;", pl.Pre), fmt.Sprintf("$var(cdr_cap) = %d;", pl.Strang), `$var(sk) = "cdr_dropped";`, "sht_lock(\"cdrdone=>$var(cdr_id)\");"} {
		if !strings.Contains(body, want) {
			t.Errorf("no %q in route[CDR_PUT]", want)
		}
	}
	// the strangers' budget is used by calls refused to addresses that are not trusted
	if !strings.Contains(cdrRoute(t, f, "CDR_SL"), `$var(cdr_class) = "u";`) {
		t.Error("no class for the refusals of strangers")
	}
}

func TestDirectionAndTheTrunkOfASource(t *testing.T) {
	c := base()
	c.Trunks = append(c.Trunks, config.Trunk{Name: "lan-pbx", Host: "10.1.2.3", Port: 5060, Transport: "udp"})
	c.Routes = append(c.Routes, config.Route{Name: "lan", Prefix: "7", Trunk: "lan-pbx"})
	f := mustRender(t, c)
	src := cdrRoute(t, f, "CDR_SRC")
	if !strings.Contains(src, `if ($si == "203.0.113.5") {`+"\n\t\t$var(cdr_ing) = \"carrier-a\";") {
		t.Errorf("the trunk of its address:\n%s", src)
	}
	dir := cdrRoute(t, f, "CDR_DIR")
	if !strings.Contains(dir, `$var(cdr_dir) = "inbound";`) || !strings.Contains(dir, `$var(cdr_tid) == "lan-pbx"`) || strings.Contains(dir, `$var(cdr_tid) == "carrier-a"`) {
		t.Errorf("direction:\n%s", dir)
	}
}

func TestTheNodeIsNamed(t *testing.T) {
	single, pair := cdrFiles(t, base()), pairFiles(t)
	for _, tc := range []struct {
		f    Files
		node string
	}{{single, "single"}, {pair, "node1"}} {
		hex := fmt.Sprintf("%x", tc.node)
		for name, body := range map[string]string{"CDR_ANSEND": cdrRoute(t, tc.f, "CDR_ANSEND"), "CDR_UNANSWERED": cdrRoute(t, tc.f, "CDR_UNANSWERED"), "expired": eventBody(t, tc.f, "event_route[htable:expired:cdrl]")} {
			if !strings.Contains(body, ` + " `+hex+`";`) {
				t.Errorf("%s does not name %s", name, tc.node)
			}
		}
		// what a call keeps goes to the other node: it must not name the node that made it, since the one that ends the call writes the record
		for _, r := range []string{"CDR_SFX", "CDR_ANSWER", "CDR_KNOWN"} {
			if strings.Contains(cdrRoute(t, tc.f, r), hex) {
				t.Errorf("route[%s] names the node", r)
			}
		}
	}
}

func TestTheServiceIsGivenItsLimits(t *testing.T) {
	c := base()
	c.CDR = &config.CDR{RetentionDays: 30, MaxTotalMB: 256, FileMB: 8, Fsync: "always"}
	f := mustRender(t, c)
	var got struct {
		Enabled       bool   `json:"enabled"`
		RetentionDays int    `json:"retention_days"`
		MaxTotalMB    int    `json:"max_total_mb"`
		FileMB        int    `json:"file_mb"`
		Fsync         string `json:"fsync"`
	}
	if err := json.Unmarshal([]byte(f[CDRConfigFile]), &got); err != nil {
		t.Fatal(err)
	}
	if !got.Enabled || got.RetentionDays != 30 || got.MaxTotalMB != 256 || got.FileMB != 8 || got.Fsync != "always" {
		t.Fatalf("%+v", got)
	}
}

// A flood over its budget adds nothing to the once-only table, and a refusal of a duplicate INVITE cannot take the id of the live call.
func TestARecordOverItsBudgetLeavesNoMarkAndTheIDHasTheBranch(t *testing.T) {
	f := mustRender(t, base())
	body := cdrRoute(t, f, "CDR_PUT")
	mark, over := strings.Index(body, `$sht(cdrdone=>$var(cdr_id)) = 1;`), strings.Index(body, `$var(cdr_n) > $var(cdr_cap)`)
	if mark < 0 || over < 0 || mark < over {
		t.Errorf("the mark is set at %d, before the budget is checked at %d", mark, over)
	}
	if !strings.Contains(cdrRoute(t, f, "CDR_ID"), `$cs + "|" + $via0(branch)`) {
		t.Error("the id does not hold the branch")
	}
}
