// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"fmt"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// psapBase is base() with "carrier-a" a 911 centre that passes transfers and "pbx" a trunk that passes them and is not one.
func psapBase() config.Config {
	c := referPass(referPass(base(), "carrier-a"), "pbx")
	c.Trunks[0].PSAP = true
	c.Emergency = &config.Emergency{Numbers: []string{"911"}}
	return c
}

func TestOnlyA911CentreOnTheCalleeSideTransfersAnEmergencyCall(t *testing.T) {
	g := scriptPart(t, mustRender(t, psapBase())["kamailio.cfg"], "route[REFER_GATE]")
	wantIn(t, "script", g,
		"$var(rpsap) = 0;",
		`$dlg_var(trunk_id) =~ "^carrier-a$") {`,
		"if ($var(rem) == 1 && $var(rpsap) != 1) {",
	)
	if strings.Contains(g, `"^pbx$"`) {
		t.Errorf("a trunk that is not a 911 centre may transfer an emergency call:\n%s", g)
	}
	g = scriptPart(t, mustRender(t, referPass(base(), "carrier-a"))["kamailio.cfg"], "route[REFER_GATE]")
	if strings.Contains(g, "$var(rpsap) = 1;") {
		t.Errorf("without a psap trunk nothing may:\n%s", g)
	}
}

// Priority for the new call follows a verified emergency only: a marker anyone may write (which "urgent" alone can come from) earns none.
func TestThePriorityFollowsAVerifiedEmergencyOnly(t *testing.T) {
	m := mustRender(t, psapBase())["kamailio.cfg"]
	wantIn(t, "script", scriptPart(t, m, "route[REFER_GATE]"),
		`if ($dlg_var(emergency) == "1" || $dlg_var(g911) == "1" || $dlg_var(lostc) == "1" || $dlg_var(xemg) == "1") {`)
	wantIn(t, "script", scriptPart(t, m, "route[REFER_REWRITE]"), `if ($var(rver) == 1 && $var(rpsap) == 1) {`)
}

// The transfer call is recognised once, by the address the REFER went to and the number (or the replaced Call-ID) it named. It gets what a strong
// emergency marker gets (flags 2, 3 and 4: it rings until a side ends it), and never the mark that goes over a paid limit on a marker (flag 7).
func TestTheTransferCallIsRecognisedOnceAndGoesOverNoPaidLimit(t *testing.T) {
	f := mustRender(t, psapBase())
	m := f["kamailio.cfg"]
	r := scriptPart(t, m, "route[XFER_TAKE]")
	wantIn(t, "script", r, `$var(xkey) = "n:" + $(rU{s.unescape.user});`, `$var(xkey) = "r:" +`, `sht_lock("xferlk=>$var(xs)");`,
		"setflag(8);", "setflag(2);", "setflag(3);", "setflag(4);", "$avp(xrt) = $var(xto);", `append_hf("Require: replaces\r\n");`)
	if strings.Contains(r, "setflag(7)") {
		t.Error("XFER_TAKE holds setflag(7)")
	}
	flood := scriptPart(t, m, "route[FLOOD]")
	take, retx := strings.Index(flood, "route(XFER_TAKE);"), strings.Index(flood, "t_lookup_request()")
	skip, class := strings.Index(flood, "if (isflagset(8) && $var(g911) != 1) {"), strings.Index(flood, "route(EMERGENCY);")
	if take < 0 || take > retx || skip < retx || skip > class {
		t.Errorf("XFER_TAKE must come before the retransmission check, and the marked call return before the limits (%d %d %d %d):\n%s", take, retx, skip, class, flood)
	}
	wantIn(t, "script", m, `isflagset(8)`, `$dlg_var(xemg) = "1";`, `htable", "xfer=>size=8;autoexpire=60;`)
}

// Without the emergency class there is no flag 2: the recognised call is still spared the rate limits.
func TestTheTransferCallWithoutTheEmergencyClass(t *testing.T) {
	c := psapBase()
	c.Emergency = nil
	c.Trunks[0].MaxCPS = 5
	f := mustRender(t, c)
	r := scriptPart(t, f["kamailio.cfg"], "route[XFER_TAKE]")
	if strings.Contains(r, "setflag(2)") {
		t.Errorf("no class, no class flag:\n%s", r)
	}
	wantIn(t, "script", f["routes.cfg"], "if (!isflagset(5) && !isflagset(8)) {")
}

func TestAttendedTransferIsCheckedAgainstTheCallsTheSBCHolds(t *testing.T) {
	f := mustRender(t, psapBase())
	m := f["kamailio.cfg"]
	wantIn(t, "script", m, `htable", "xdlg=>size=14;autoexpire=`)
	start := m[strings.Index(m, "event_route[dialog:start] {"):]
	wantIn(t, "script", start[:strings.Index(start, "\n}\n")], "route(XDLG_KEEP);")
	end := m[strings.Index(m, "event_route[dialog:end] {"):]
	wantIn(t, "script", end[:strings.Index(end, "\n}\n")], "$sht(xdlg=>$dlg_var(ckey)) = $null;")
	wantIn(t, "script", scriptPart(t, m, "route[REFER_REPLACED]"), `$var(xto) = "";`, "$sht(xdlg=>$var(rck))", `$var(rfh) == $var(bft) && $var(rth) == $var(btt)`,
		`$var(rfh) == $var(btt) && $var(rth) == $var(bft)`)
	wantIn(t, "script", scriptPart(t, m, "route[REFER_GATE]"), "route(REFER_REPLACED);", `(replaces|geolocation|geolocation-routing|call-info)=`)
	wantIn(t, "script", m, `$var(rhdrs) =~ "%([01][0-9a-fA-F]|7[fF])"`)
	// every trunk can be the one a replaced call is on, whether or not a route names it
	c := psapBase()
	c.Trunks = append(c.Trunks, config.Trunk{Name: "spare", Host: "203.0.113.77", Port: 5060, Transport: "udp"})
	d := mustRender(t, c)["routes.cfg"]
	wantIn(t, "script", d, "if ($avp(xrt) != $null) {", `$var(rt) =~ "^spare$"`)
}

func TestALongEventIsRefused(t *testing.T) {
	g := scriptPart(t, mustRender(t, referPass(base(), "carrier-a"))["kamailio.cfg"], "route[REFER_GATE]")
	wantIn(t, "script", g, "$(var(rev){s.len}) > 128")
}

// A 911 center's transfer target is often a code, not a number: digits, * and #. A listed one is an emergency destination.
func TestATransferCodeOfA911CentreSurvives(t *testing.T) {
	c := psapBase()
	c.Trunks[0].TransferCodes = []string{"*9XXXXX", "#51", "48."}
	f := mustRender(t, c)
	g := scriptPart(t, f["kamailio.cfg"], "route[REFER_GATE]")
	wantIn(t, "gate", g,
		`$var(rv) = $(var(rv){s.unescape.user});`,
		`$var(rnum) =~ "^([*]9[0-9][0-9][0-9][0-9][0-9]|#51|48[0-9]+)$"`,
		`$var(rpe) == 1 && $var(rnum) =~ "^[+*#0-9]+$"`,
	)
	wantIn(t, "rewrite", scriptPart(t, f["kamailio.cfg"], "route[REFER_REWRITE]"), "$var(rusr) = $(var(rnum){s.escape.user});", "<sip:$var(rusr)@")
	take := scriptPart(t, f["kamailio.cfg"], "route[XFER_TAKE]")
	wantIn(t, "take", take, `$(rU{s.unescape.user})`, "if ($(var(xv){s.select,2,|}) == \"1\") {\n\t\t\tsetflag(5);")
	if strings.Contains(take, "setflag(7)") {
		t.Errorf("flag 7:\n%s", take)
	}
}

// The ESInet looks a transfer code up itself: on a 911 center's emergency transfer the REFER points at the side that receives it (the default for a
// psap trunk), with the target as sent and no host of this network, and no transfer call is expected.
func TestA911CentreTransferGoesToThePeerAsSent(t *testing.T) {
	c := psapBase()
	m := mustRender(t, c)["kamailio.cfg"]
	g := scriptPart(t, m, "route[REFER_GATE]")
	wantIn(t, "gate", g, "$var(rpeer) = 0;", "if ($var(rpe) == 1 && $dlg_var(trunk_id) =~ \"^carrier-a$\") {\n\t\t$var(rpeer) = 1;",
		`$var(rraw) = `, "if ($var(rpeer) == 1 && $(var(rraw){s.unescape.user}) != $var(rnum)) {", `if ($var(rrep) != "") {`)
	w := scriptPart(t, m, "route[REFER_REWRITE]")
	wantIn(t, "peer", scriptPart(t, m, "route[REFER_PEER]"), "$var(phost) = $dlg_var(caller_ip);")
	wantIn(t, "rewrite", w, `append_hf("Refer-To: <sip:$var(rraw)@$var(phost)$var(rqs)>\r\n");`,
		`append_hf("Refer-To: <tel:$var(rraw)$var(rqs)>\r\n");`, "if ($var(rpeer) == 0 && ")
	// "sbc" keeps even that transfer at the SBC
	c.Trunks[0].ReferTo = config.ReferToSBC
	if s := scriptPart(t, mustRender(t, c)["kamailio.cfg"], "route[REFER_GATE]"); strings.Contains(s, "$var(rpeer) = 1;") {
		t.Errorf("sbc:\n%s", s)
	}
	// "peer" on another trunk: all its transfers, to the trunk's own address when the caller asks
	c = psapBase()
	c.Trunks[1].ReferTo = config.ReferToPeer
	m = mustRender(t, c)["kamailio.cfg"]
	wantIn(t, "gate", scriptPart(t, m, "route[REFER_GATE]"), "if ($var(rask) == 0 && $dlg_var(trunk_id) =~ \"^pbx$\") {\n\t\t$var(rpeer) = 1;")
	wantIn(t, "peer", scriptPart(t, m, "route[REFER_PEER]"), `$var(phost) = "pbx.example.com:5070;transport=tcp";`)
}

// The answer to a retransmission is kept for that one request: its Call-ID, From tag, CSeq, branch and sender.
func TestARecognisedTransferCallAdmitsNoOther(t *testing.T) {
	r := scriptPart(t, mustRender(t, psapBase())["kamailio.cfg"], "route[XFER_TAKE]")
	i := strings.Index(r, "$var(xm) = ")
	if i < 0 {
		t.Fatal("no memo key")
	}
	line, _, _ := strings.Cut(r[i:], "\n")
	wantIn(t, "memo key", line, "$(ci{s.md5})", "$(ft{s.md5})", "$cs", "$(var(xb){s.md5})", "$var(xk)")
	wantIn(t, "take", r, `$var(xb) = $via0(branch) + " " + $via0(host) + " " + $via0(port);`)
}

// One REFER is one token, however many addresses the side it went to has.
func TestOneTransferOneToken(t *testing.T) {
	c := psapBase()
	c.Trunks[0].Sources = []string{"203.0.113.5", "203.0.113.6"}
	m := mustRender(t, c)["kamailio.cfg"]
	keep := scriptPart(t, m, "route[XFER_KEEP]")
	if n := strings.Count(keep, "route(XFER_ADD);"); n != 1 {
		t.Errorf("%d tokens a REFER:\n%s", n, keep)
	}
	wantIn(t, "keep", keep, `$var(xside) = "g:carrier-a";`, `$sht(xfer=>p|203.0.113.5|$var(xkey)) = $var(xside);`, `$sht(xfer=>p|203.0.113.6|$var(xkey)) = $var(xside);`)
	wantIn(t, "add", scriptPart(t, m, "route[XFER_ADD]"), `$var(xs) = $var(xside) + "|" + $var(xkey);`)
	wantIn(t, "take", scriptPart(t, m, "route[XFER_TAKE]"), `$sht(xfer=>p|$var(xk))`)
}

// refer_to "peer" for a caller: on the trunk's own link only, and only when every trunk with that address is peer.
func TestPeerForACallerNeedsItsLinkAndEveryTrunkOfTheAddress(t *testing.T) {
	c := psapBase()
	c.Listen.Addresses = []string{"198.51.100.10"}
	c.Trunks[1].Sources = []string{"203.0.113.9"}
	c.Trunks[0].ReferTo = config.ReferToPeer
	c.Trunks = append(c.Trunks, config.Trunk{Name: "spare", Host: "203.0.113.5", Port: 5062, Transport: "udp"})
	g := scriptPart(t, mustRender(t, c)["kamailio.cfg"], "route[REFER_GATE]")
	link := c.Trunks[0].Local(c.Listen)
	wantIn(t, "gate", g,
		"if ($var(rask) == 1 && $dlg_var(caller_ip) == \"203.0.113.5\" && $dlg_var(cri) == \""+link+"\") {\n\t\t$var(rpok) = 1;",
		"$var(rpno) = 1;", "if ($var(rpok) == 1 && $var(rpno) == 0) {")
}

// A replaced call's caller is told apart by the listener it came in on too.
func TestReplacesComparesTheLink(t *testing.T) {
	c := psapBase()
	c.Listen.Addresses = []string{"198.51.100.10"}
	c.Trunks[1].Sources = []string{"203.0.113.9"}
	m := mustRender(t, c)["kamailio.cfg"]
	wantIn(t, "keep", scriptPart(t, m, "route[XDLG_KEEP]"), `+ "|" + $dlg_var(cri);`)
	link := c.Trunks[0].Local(c.Listen)
	wantIn(t, "find", scriptPart(t, m, "route[REFER_REPLACED]"), "$var(bcri) = $(var(xv){s.select,6,|});", `$var(bcri) == "`+link+`"`, `$dlg_var(cri) == "`+link+`"`)
	wantIn(t, "side", scriptPart(t, m, "route[REFER_SIDE]"), `$var(bip) == "203.0.113.5" && $var(bcri) == "`+link+`"`)
}

// The early return for a recognised transfer call leaves no variable of the message before.
func TestTheEarlyReturnSetsTheEmergencyVariables(t *testing.T) {
	flood := scriptPart(t, mustRender(t, psapBase())["kamailio.cfg"], "route[FLOOD]")
	i := strings.Index(flood, "if (isflagset(8) && $var(g911) != 1) {")
	if i < 0 {
		t.Fatalf("no early return:\n%s", flood)
	}
	block, _, _ := strings.Cut(flood[i:], "return;")
	wantIn(t, "early return", block, "$var(emerg) = 1;", "$var(strong) = 0;", "$var(eid) = $si;")
}

// An htable lock is the lock of one slot, and every read and write of a key takes its key's slot: two workers that each hold a slot of a table and touch
// another key of it can wait for each other for ever. The locks of the transfer are therefore taken in a table of their own, whose keys are never read
// or written.
func TestTheTransferLocksCannotDeadlock(t *testing.T) {
	m := mustRender(t, psapBase())["kamailio.cfg"]
	wantIn(t, "script", m, `modparam("htable", "htable", "xferlk=>size=8;")`)
	if strings.Contains(m, "$sht(xferlk=>") {
		t.Error("the lock table holds no entries")
	}
	for _, name := range []string{"route[XFER_ADD]", "route[XFER_TAKE]"} {
		r := scriptPart(t, m, name)
		wantIn(t, name, r, `sht_lock("xferlk=>$var(xs)");`, `sht_unlock("xferlk=>$var(xs)");`)
		if strings.Contains(r, `sht_lock("xfer=>`) {
			t.Errorf("%s locks a slot of the table it reads and writes:\n%s", name, r)
		}
	}
}

// Every transfer call that is expected ends on its own, a minute after its REFER: a later REFER to the same number, or another one being taken, does not
// keep it (a count whose entry each of them renews would).
func TestEveryExpectedTransferCallEndsOnItsOwn(t *testing.T) {
	m := mustRender(t, psapBase())["kamailio.cfg"]
	add := scriptPart(t, m, "route[XFER_ADD]")
	wantIn(t, "add", add, "route(XFER_PRUNE);", `$var(xe) = "" + ($Ts + 60) + "/" + $var(xv) + ";.";`, `$var(xl) = $(var(xl){s.substr,0,$var(xlen)}) + $var(xe);`)
	wantIn(t, "take", scriptPart(t, m, "route[XFER_TAKE]"), "route(XFER_PRUNE);")
	wantIn(t, "prune", scriptPart(t, m, "route[XFER_PRUNE]"), "<= $Ts")
	for _, gone := range []string{"xfer=>v|", "$var(xn)"} {
		if strings.Contains(m, gone) {
			t.Errorf("the script still holds %s", gone)
		}
	}
}

// A call may last longer than timers.max_call_seconds (nothing ends it): what an attended transfer is checked against is kept as long as the call.
func TestTheCallsAReplacesNamesAreKeptAsLongAsTheCallSlots(t *testing.T) {
	m := mustRender(t, psapBase())["kamailio.cfg"]
	wantIn(t, "script", m, fmt.Sprintf(`htable", "xdlg=>size=14;autoexpire=%d;`, neverSeconds))
}

// An attended transfer's call goes to the replaced call's trunk alone: a rule its number matches gives it no further destination, and no hand-over to
// the default trunk of the location routing.
func TestTheReplacingCallCannotLeaveTheReplacedCallsTrunk(t *testing.T) {
	c := psapBase()
	c.Routing = []config.RoutingRule{{Name: "list", Prefix: "1555", To: []string{"carrier-a", "pbx"}}}
	d := routeBody(t, mustRender(t, c), "DISPATCH")
	i := strings.Index(d, "if ($avp(xrt) != $null) {")
	if i < 0 {
		t.Fatal("no xrt block")
	}
	block, _, _ := strings.Cut(d[i:], "\n\t}\n")
	for n := 1; n <= routeSlots; n++ {
		wantIn(t, "xrt", block, fmt.Sprintf(`$var(rn%d) = "";`, n))
	}
}

// An INVITE that replaces a call the SBC holds may only replace, with or without an expected transfer call (late, from another address, a retry), and a
// retry after an authentication challenge is still the transfer call.
func TestAReplacingCallMayOnlyReplaceAndARetryIsStillExpected(t *testing.T) {
	r := scriptPart(t, mustRender(t, psapBase())["kamailio.cfg"], "route[XFER_TAKE]")
	wantIn(t, "take", r,
		`if ($var(xsos) == 0 && $hdr(Replaces) != $null && $sht(xdlg=>$(hdr(Replaces){s.select,0,;}{s.trim}{s.md5})) != $null) {`,
		`$var(xr) = "t|" + $(ci{s.md5}) + $(ft{s.md5}) + "|" + $var(xk);`,
		`$(cs{s.int}) > $(var(xo){s.select,0,/}{s.int}) && $(var(xo){s.select,1,/}{s.int}) < 3`,
	)
	if strings.Index(r, "sht(xdlg=>") > strings.Index(r, "return;") {
		t.Errorf("the protection must not depend on an expected call:\n%s", r)
	}
}

// With several listeners an expected call is known by the link it comes in on too. Not with the topology hidden: the Refer-To then names one address.
func TestAnExpectedCallIsKnownByItsLink(t *testing.T) {
	c := psapBase()
	c.Listen.Addresses = []string{"198.51.100.10"}
	c.Trunks[1].Sources = []string{"203.0.113.9"}
	m := mustRender(t, c)["kamailio.cfg"]
	keep := scriptPart(t, m, "route[XFER_KEEP]")
	wantIn(t, "keep", keep, `$sht(xfer=>p|203.0.113.5@`+c.Trunks[0].Local(c.Listen)+`|$var(xkey))`,
		`$sht(xfer=>p|$dlg_var(caller_ip)@$dlg_var(cri)|$var(xkey))`)
	wantIn(t, "take", scriptPart(t, m, "route[XFER_TAKE]"), `$var(xk) = $si + "@" + $Ri + "|" + $var(xkey);`)
	c.TopologyHiding = &config.TopologyHiding{}
	m = mustRender(t, c)["kamailio.cfg"]
	wantIn(t, "take", scriptPart(t, m, "route[XFER_TAKE]"), `$var(xk) = $si + "|" + $var(xkey);`)
}

// A real call to an emergency number is counted, logged and marked as one, whether or not it was also an expected transfer call.
func TestAnEmergencyNumberDialledIsNeverSpared(t *testing.T) {
	wantIn(t, "flood", scriptPart(t, mustRender(t, psapBase())["kamailio.cfg"], "route[FLOOD]"), "if (isflagset(8) && $var(g911) != 1) {")
}

// A 911 center transfers an emergency call it answered: by the dialog's state too, which a copy of the dialog on the other node has.
func TestA911CentreTransfersOnlyACallThatIsAnswered(t *testing.T) {
	g := scriptPart(t, mustRender(t, psapBase())["kamailio.cfg"], "route[REFER_GATE]")
	wantIn(t, "gate", g, `if ($var(rask) == 0 && ($dlg_var(answered) == "1" || $dlg(state) == 3 || $dlg(state) == 4) && $dlg_var(trunk_id) =~ "^carrier-a$") {`)
}

// A call routed by location that replaces a call is not handed to the default trunk when its trunk fails.
func TestTheReplacingCallIsNotHandedToTheDefaultTrunk(t *testing.T) {
	_, routes := overflowFiles(t, func(c *config.Config) { c.Trunks[0].Refer = config.ReferPass })
	wantIn(t, "routes", routes, "if ($var(lostcall) == 1 && $avp(xrt) == $null) {\n\t\t\t$var(lovf) = 1;")
}

// With several listeners one address on two links is two sides: each is noted on its own link, and the caller is told apart by the link it came in on.
func TestOneAddressOnTwoLinksIsTwoSides(t *testing.T) {
	c := psapBase()
	c.Listen.Addresses = []string{"198.51.100.10"}
	c.Trunks = []config.Trunk{c.Trunks[0], {Name: "other", Host: "203.0.113.5", Port: 5060, Transport: "udp", LocalAddress: "198.51.100.10"}}
	c.Routes = c.Routes[:1]
	keep := scriptPart(t, mustRender(t, c)["kamailio.cfg"], "route[XFER_KEEP]")
	for name, link := range map[string]string{"carrier-a": "192.0.2.10", "other": "198.51.100.10"} {
		wantIn(t, "keep", keep, "if ($dlg_var(caller_ip) == \"203.0.113.5\" && $dlg_var(cri) == \""+link+"\") {\n\t\t\t$var(xside) = \"g:"+name+
			"\";\n\t\t\t$sht(xfer=>p|203.0.113.5@"+link+"|$var(xkey)) = $var(xside);\n\t\t}")
	}
}

// The SBC makes no call to an emergency destination refusable: it gets no Require header, whatever its Replaces names.
func TestAnEmergencyDestinationIsNeverGivenARequire(t *testing.T) {
	r := scriptPart(t, mustRender(t, psapBase())["kamailio.cfg"], "route[XFER_TAKE]")
	wantIn(t, "take", r,
		"route(GUARANTEE);",
		`if ($var(g911) == 1 || $(ru{s.tolower}) =~ "^urn:service:sos([.][a-z0-9_.-]+)?(;.*)?$") {`,
		"if ($var(xsos) == 0 && $hdr(Replaces) != $null && $sht(xdlg=>",
		"if ($var(xsos) == 0 && $hdr(Replaces) != $null && $var(xheld) == 0) {",
	)
	if n := strings.Count(r, "Require: replaces"); n != 2 {
		t.Errorf("%d places add the header", n)
	}
}
