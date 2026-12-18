// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

func topoConfig() config.Config {
	c := base()
	c.TopologyHiding = &config.TopologyHiding{}
	return c
}

func topoFiles(t *testing.T, c config.Config) Files {
	t.Helper()
	f, err := KamailioWith(c, licenseWith(), Runtime{})
	if err != nil {
		t.Fatalf("%v", err)
	}
	return f
}

func TestWithoutATopologySectionNothingOfItIsRendered(t *testing.T) {
	f := topoFiles(t, base())
	for n, s := range f {
		for _, w := range []string{"topoh", "topos", "topology", "TOPO_", "topo=>", "mask_key", "mask_ip"} {
			if strings.Contains(s, w) {
				t.Errorf("%s has %q", n, w)
			}
		}
	}
}

// There is no module and no key: nothing the other side holds is made from an address by a function that anyone who knows the function could undo.
func TestTopologyHidingUsesNoMaskingModuleAndNeedsNoKey(t *testing.T) {
	f := topoFiles(t, topoConfig())
	for n, s := range f {
		for _, w := range []string{"topoh", "topos", "mask_key", "mask_ip", "topology-secret"} {
			if strings.Contains(s, w) {
				t.Errorf("%s has %q", n, w)
			}
		}
	}
}

// The table of the contacts is copied to the other node of a pair, with the calls: a call that fails over goes on with its requests reaching each side.
func TestTheTopologyTableIsCopiedToTheOtherNodeOfAPair(t *testing.T) {
	if k := topoFiles(t, topoConfig())["kamailio.cfg"]; !strings.Contains(k, `"topo=>size=14;autoexpire=`) || strings.Contains(grepLine(k, `"topo=>`), "dmqreplicate") {
		t.Errorf("a single node: %s", grepLine(k, `"topo=>`))
	}
	c, e := haPairConfig()
	c.TopologyHiding = &config.TopologyHiding{}
	f, err := KamailioWith(c, e, Runtime{SessionPassword: testSessionPassword})
	if err != nil {
		t.Fatal(err)
	}
	if l := grepLine(f["kamailio.cfg"], `"topo=>`); !strings.Contains(l, "dmqreplicate=1;") {
		t.Errorf("a pair: %q", l)
	}
}

// The Contact each side is given is this SBC's own address, on the port of the transport the message goes out on, and the Request-URI of a request of the
// dialog is the one the receiver gave.
func TestTheContactGivenIsTheSBCsOwnAddressAndNothingMore(t *testing.T) {
	c := topoConfig()
	c.Listen.Addresses = []string{"192.0.2.77"}
	for i := range c.Trunks {
		c.Trunks[i].Host = "198.51.100." + string(rune('1'+i)) // with several listen addresses a trunk is an address
	}
	c.TopologyHiding.MaskAddress = "192.0.2.77"
	k := topoFiles(t, c)["kamailio.cfg"]
	if !strings.Contains(k, `$var(tcuri) = "sip:192.0.2.77:`) {
		t.Errorf("the chosen address is not the Contact: %s", grepLine(k, "tcuri) ="))
	}
	for _, w := range []string{"route[TOPO_OUT] {", "route[TOPO_IN] {", "route[TOPO_CONTACT] {", `$sht(topo=>c:$var(tk):$ft)`, `$ru = $var(tru);`} {
		if !strings.Contains(k, w) {
			t.Errorf("the script lacks %q", w)
		}
	}
}

// The next hop of a request of the dialog is the peer of the dialog; setting the Request-URI must not change it.
func TestTheRequestURIIsSetWithoutChangingTheNextHop(t *testing.T) {
	k := topoFiles(t, topoConfig())["kamailio.cfg"]
	out := k[strings.Index(k, "route[TOPO_OUT] {"):]
	out = out[:strings.Index(out, "\n}\n")]
	a, b, c := strings.Index(out, "$var(tdu) = $du;"), strings.Index(out, "$ru = $var(tru);"), strings.Index(out, "$du = $var(tdu);")
	if a < 0 || b < a || c < b {
		t.Errorf("the next hop is not kept around the Request-URI: %d %d %d", a, b, c)
	}
}

// What is left out and put back: the Via lines of the sender go under the one of this SBC in the answer, its Record-Route lines come back with ours, and the
// lines of the other side are never copied.
func TestTheViaAndRecordRouteLinesAreKeptForTheAnswerAndLeftOut(t *testing.T) {
	k := topoFiles(t, topoConfig())["kamailio.cfg"]
	out := k[strings.Index(k, "route[TOPO_OUT] {"):]
	out = out[:strings.Index(out, "\n}\n")]
	for _, w := range []string{`$avp(tvia) = $(hdr(Via)[*]);`, `$avp(trr) = $(hdr(Record-Route)[*]);`, `remove_hf("Via");`, `remove_hf("Record-Route");`} {
		if !strings.Contains(out, w) {
			t.Errorf("a request does not do %q", w)
		}
	}
	in := k[strings.Index(k, "route[TOPO_IN] {"):]
	in = in[:strings.Index(in, "\n}\n")]
	for _, w := range []string{`$var(tl) = $avp(tvia);`, `remove_hf("Record-Route");`, `$var(tln) = "Record-Route";`, `route(TOPO_APPEND);`, `remove_hf("Contact");`, `$dlg_var(t_via) = $avp(tviar);`} {
		if !strings.Contains(in, w) {
			t.Errorf("an answer does not do %q", w)
		}
	}
	// the reply route ends with it, after the places that apply the changes (an answer kept for a retransmission would otherwise be lost), and the one early
	// return that still relays an answer has it too
	reply := k[strings.Index(k, "onreply_route[MEDIA_REPLY] {"):]
	reply = reply[:strings.Index(reply, "\n}\n")]
	if i, j := strings.LastIndex(reply, "route(NORMALIZE_CL);"), strings.LastIndex(reply, "route(TOPO_IN);"); i < 0 || j < i {
		t.Error("an answer is not hidden at the end of its reply route")
	}
	if i := strings.Index(reply, "return;"); i >= 0 && strings.Contains(reply, "route(FORK_LOSER);") && !strings.Contains(reply[:i], "route(TOPO_IN);") {
		t.Error("an answer of a branch that did not win is relayed without being hidden")
	}
	// the request: after the last change of the body, before the Record-Route of this SBC is added
	if i, j := strings.Index(k, "route(TOPO_OUT);"), strings.Index(k, "\t\trecord_route();"); i < 0 || j < i {
		t.Errorf("the request is not hidden before the record_route: %d %d", i, j)
	}
}

// The addresses of the Record-Route lines of this SBC: every address it listens on, an IPv6 address in brackets, written so that the script's pattern reads it.
func TestTheRecordRoutePatternHasEveryListenAddress(t *testing.T) {
	c := topoConfig()
	c.Listen.Addresses = []string{"2001:db8::10"}
	c.RTPEngine.MediaAddresses = []string{"192.0.2.11", "2001:db8::11"}
	for i := range c.Trunks {
		c.Trunks[i].Host = "198.51.100." + string(rune('1'+i))
	}
	got := topologyOurs(c)
	if !strings.Contains(got, "[[]2001:db8::10[]]") || !strings.Contains(got, "|") || strings.Contains(got, `\`) || strings.Count(got, "[.]") < 3 {
		t.Errorf("the pattern: %q", got)
	}
	k := topoFiles(t, c)["kamailio.cfg"]
	if !strings.Contains(k, `=~ "^[ ]*<sips?:(`+got+`)(:[0-9]+)?[;>]"`) {
		t.Errorf("the script does not use the pattern: %s", grepLine(k, "<sips?:"))
	}
}

func grepLine(s, w string) string {
	for _, l := range strings.Split(s, "\n") {
		if strings.Contains(l, w) {
			return l
		}
	}
	return ""
}

// The contacts expire a little after the dialog ends, and are not deleted at once: the BYE that ends it is relayed after the dialog has seen it.
func TestTheContactsExpireShortlyAfterTheDialogEnds(t *testing.T) {
	k := topoFiles(t, topoConfig())["kamailio.cfg"]
	end := k[strings.Index(k, "event_route[dialog:end] {"):]
	end = end[:strings.Index(end, "\n}\n")]
	for _, w := range []string{`$shtex(topo=>c:$var(tk):$dlg(from_tag)) = 32;`, `$shtex(topo=>c:$var(tk):$dlg(to_tag)) = 32;`} {
		if !strings.Contains(end, w) {
			t.Errorf("the end of a dialog does not do %q", w)
		}
	}
}

// The copy of the trunk's 200 that comes after tm has let go of the transaction is passed on without one and has only the Via of this SBC: it is given the lines that
// the first copy was.
func TestALateCopyOfTheAnswerIsGivenTheLinesOfTheFirstWhileTheTopologyIsHidden(t *testing.T) {
	k := topoFiles(t, topoConfig())["kamailio.cfg"]
	late := k[strings.Index(k, "route[LATE_REPLY] {"):]
	late = late[:strings.Index(late, "\n}\n")]
	if !strings.Contains(late, "route(TOPO_LATE);") {
		t.Error("a late copy is passed on as it came")
	}
	if off := topoFiles(t, base())["kamailio.cfg"]; strings.Contains(off, "TOPO_LATE") {
		t.Error("without the section the script has the route")
	}
}

// The findings of the security review of the design.

func topoRoute(k, name string) string {
	i := strings.Index(k, name+" {")
	if i < 0 {
		return ""
	}
	r := k[i:]
	if j := strings.Index(r, "\n}\n"); j >= 0 {
		r = r[:j]
	}
	return r
}

// A variable of a worker outlives the message: the request route starts with $var(topoin) = 0, or a request that never passed the authentication of the dialog
// would find it still 1 from the one before.
func TestTheDialogFlagIsResetAtTheStartOfEveryRequest(t *testing.T) {
	k := topoFiles(t, topoConfig())["kamailio.cfg"]
	req := topoRoute(k, "request_route")
	if i := strings.Index(req, "$var(topoin) = 0;"); i < 0 || i > 600 {
		t.Errorf("the flag is not reset at the start of the request route (at %d)", i)
	}
}

// The next hop of a request that carries a Request-URI from the table is the dialog's peer: it is never relayed without one.
func TestTheRequestURIIsOnlySetWhereTheNextHopIsTheDialogsPeer(t *testing.T) {
	out := topoRoute(topoFiles(t, topoConfig())["kamailio.cfg"], "route[TOPO_OUT]")
	if !strings.Contains(out, "$du != $null") {
		t.Error("the Request-URI is set without checking that the next hop is set")
	}
}

// An answer has the one Via of this SBC and no other: a far side that adds a line is not followed (the line would be the next hop of the copy that tm does not
// hold, or what the sender is answered at).
func TestAnAnswerWithAnotherViaThanTheSBCsIsRefusedWhileTheTopologyIsHidden(t *testing.T) {
	k := topoFiles(t, topoConfig())["kamailio.cfg"]
	rr := topoRoute(k, "reply_route")
	if !strings.Contains(rr, `$(hdr(Via)[1]) != $null`) || !strings.Contains(rr, "drop;") {
		t.Errorf("an answer with a second Via is not dropped")
	}
	if strings.Contains(topoRoute(topoFiles(t, base())["kamailio.cfg"], "reply_route"), `$(hdr(Via)[1])`) {
		t.Error("without the section the reply route reads the Via")
	}
}

// What is kept is bounded: the tag is a token of at most 128 characters, a URI at most 1024 and without the characters that end one, an early contact is kept for the
// time of the ring and no more than a few per call, and a provisional answer never replaces what another answer stored.
func TestWhatTheTopologyTableKeepsIsBounded(t *testing.T) {
	k := topoFiles(t, topoConfig())["kamailio.cfg"]
	for _, w := range []string{`[!-~]{1,128}`, `[!-~]{1,1024}`, `[<>\",?]`, `$dlg_var(t_early)`} {
		if !strings.Contains(k, w) {
			t.Errorf("the script lacks %q", w)
		}
	}
	if strings.Contains(k, `[^ <>\r\n]+$`) {
		t.Error("the loose pattern of a stored URI is still there")
	}
	if !strings.Contains(topoRoute(k, "route[TOPO_OUT]"), "$shtex(topo=>c:$var(tk):$ft) = ") {
		t.Error("the contact of a first INVITE has no short expiry")
	}
}

// The end of a dialog by a timer runs on a message that has no Call-ID, so the key is made from the dialog's own.
func TestTheContactsOfADialogThatEndsByATimerExpireToo(t *testing.T) {
	k := topoFiles(t, topoConfig())["kamailio.cfg"]
	end := topoRoute(k, "event_route[dialog:end]")
	if !strings.Contains(end, "$(dlg(callid){s.md5})") || strings.Contains(end, "$var(tk) = $(ci{s.md5});") {
		t.Error("the key is made from the Call-ID of the message")
	}
	if failed := topoRoute(k, "event_route[dialog:failed]"); !strings.Contains(failed, "$shtex(topo=>") {
		t.Error("the contacts of a dialog that failed are kept to the end of the call cap")
	}
}

// A copy of the 200 that cannot be given the lines of the first is dropped, not passed on with the real ones; and what it is given is kept for an answer that was accepted.
func TestALateCopyThatCannotBeHiddenIsDropped(t *testing.T) {
	late := topoRoute(topoFiles(t, topoConfig())["kamailio.cfg"], "route[TOPO_LATE]")
	if !strings.Contains(late, "drop;") || strings.Contains(late, "return;") {
		t.Error("a copy that does not match is passed on")
	}
	in := topoRoute(topoFiles(t, topoConfig())["kamailio.cfg"], "route[TOPO_IN]")
	if i, j := strings.Index(in, "$var(ok) == 1"), strings.Index(in, "$dlg_var(t_cseq) = $cs;"); i < 0 || j < i {
		t.Error("the lines of an answer that was refused are kept for a late copy")
	}
}

// The line of this SBC in a Record-Route is the address and a port at most: a user part ending in a colon is not it.
func TestTheRecordRoutePatternTakesNoUserPart(t *testing.T) {
	k := topoFiles(t, topoConfig())["kamailio.cfg"]
	if !strings.Contains(k, `)(:[0-9]+)?[;>]"`) {
		t.Error("the pattern of this SBC's Record-Route line allows a user part")
	}
}

// An OPTIONS inside a dialog is the far side's, not a question to this SBC: the Contact has no user part, and the SBC answers its own OPTIONS only outside a dialog.
func TestAnOPTIONSInsideADialogIsNotAnsweredByTheSBC(t *testing.T) {
	k := topoFiles(t, topoConfig())["kamailio.cfg"]
	if !strings.Contains(k, `if (is_method("OPTIONS") && uri == myself && $rU == $null && !has_totag()) {`) {
		t.Error("an OPTIONS with a to-tag is answered by the SBC")
	}
}

// The lines of a reply are changed after the length was normalised: the changes are applied again, or a reply to a TCP caller from a UDP trunk that sent no
// Content-Length goes out without one.
func TestTheLengthIsGivenAgainAfterTheLinesOfAReplyAreChanged(t *testing.T) {
	k := topoFiles(t, topoConfig())["kamailio.cfg"]
	r := topoRoute(k, "route[TOPO_IN]")
	if r == "" {
		t.Fatal("no route[TOPO_IN]")
	}
	if !strings.Contains(r, `append_hf("Content-Length: $(rb{s.len})\r\n");`) || strings.Contains(r, "msg_apply_changes") || strings.Contains(r, "route(NORMALIZE_CL);") {
		t.Errorf("route[TOPO_IN] does not give the length by a header, without applying the changes (the dialog module reads the answer after the script):\n%s", r)
	}
}

// What the late copy of an answer is sent by is the address the INVITE came from, not what the caller wrote in its Via line (received, rport, the transport).
func TestTheViaLinesKeptForALateCopyNameTheSourceOfTheRequest(t *testing.T) {
	k := topoFiles(t, topoConfig())["kamailio.cfg"]
	out := topoRoute(k, "route[TOPO_OUT]")
	for _, w := range []string{"re.subst", "received|rport", ";received=\" + $si", ";rport=\" + $sp"} {
		if !strings.Contains(out, w) {
			t.Errorf("route[TOPO_OUT] has no %q:\n%s", w, out)
		}
	}
	if !strings.Contains(topoRoute(k, "route[TOPO_IN]"), "$dlg_var(t_via) = $avp(tviar);") {
		t.Error("the Via lines kept for the call are not the ones that name the source of the request")
	}
}

// The proxies the two sides asked to be on the route of the dialog stay on it: the lines of the trunk's side are kept for the requests of the caller, and the
// lines the caller's INVITE had for the requests of the trunk, and a relayed request is given them as its Route.
func TestTheRoutesOfTheProxiesOfBothSidesAreKeptAndPutOnTheRequestsOfTheDialog(t *testing.T) {
	k := topoFiles(t, topoConfig())["kamailio.cfg"]
	in, out := topoRoute(k, "route[TOPO_IN]"), topoRoute(k, "route[TOPO_OUT]")
	for _, w := range []string{"$dlg_var(t_rrt) =", "$dlg_var(t_rrc) = $avp(trr);"} {
		if !strings.Contains(in, w) {
			t.Errorf("route[TOPO_IN] does not keep %q:\n%s", w, in)
		}
	}
	for _, w := range []string{"$dlg_var(t_rrt)", "$dlg_var(t_rrc)", `$ft == $dlg(from_tag)`, `$var(tln) = "Route";`} {
		if !strings.Contains(out, w) {
			t.Errorf("route[TOPO_OUT] has no %q:\n%s", w, out)
		}
	}
}

// The dialog module takes as many Record-Route lines off the route set of the trunk as the caller's INVITE had, and the trunk never gets them: a line of the SBC's
// own address is sent in the place of each, and told from the real ones of the SBC by its parameter.
func TestAPlaceholderTakesTheRecordRouteLineOfTheCallersProxyForTheDialogModule(t *testing.T) {
	k := topoFiles(t, topoConfig())["kamailio.cfg"]
	in, out := topoRoute(k, "route[TOPO_IN]"), topoRoute(k, "route[TOPO_OUT]")
	if !strings.Contains(out, ";lr;topod>") {
		t.Errorf("route[TOPO_OUT] sends no placeholder:\n%s", out)
	}
	if !strings.Contains(in, `"topod"`) {
		t.Errorf("route[TOPO_IN] does not leave the placeholders out:\n%s", in)
	}
	if !strings.Contains(in, `"maddr"`) {
		t.Errorf("route[TOPO_IN] takes a line with another address in it for the SBC's own:\n%s", in)
	}
}

// A request of an early dialog gives a contact only for a tag the SBC has an answer for: a sender cannot make entries of tags it makes up.
func TestARequestCannotMakeTheTableHoldContactsOfTagsItMakesUp(t *testing.T) {
	k := topoFiles(t, topoConfig())["kamailio.cfg"]
	out := topoRoute(k, "route[TOPO_OUT]")
	if !strings.Contains(out, "$sht(topo=>c:$var(tk):$ft) =~") && !strings.Contains(out, "$ft == $dlg(from_tag)") {
		t.Errorf("route[TOPO_OUT] stores the contact of any tag:\n%s", out)
	}
	if strings.Contains(out, "is_method(\"INVITE|UPDATE\") && $var(tcu) =~ \"^sips?:[!-~]{1,1024}$\" && !($var(tcu) =~ \"[<>\\\",?]\") && $ft =~ \"^[!-~]{1,128}$\") {") && !strings.Contains(out, "$var(tknown)") {
		t.Errorf("the store is not gated by a known tag:\n%s", out)
	}
}

// A request with one Via line has nothing after the first one: the rest is cut only when there is one, or the transformation says "substr out of range" in the log.
func TestTheRestOfTheViaLinesIsCutOnlyWhenThereIsOne(t *testing.T) {
	out := topoRoute(topoFiles(t, topoConfig())["kamailio.cfg"], "route[TOPO_OUT]")
	i, j := strings.Index(out, "s.substr"), strings.Index(out, `$(avp(tvia){s.select,1,,}) != $null`)
	if i < 0 || j < 0 || j > i {
		t.Errorf("the rest of the Via lines is cut without a check that there is one:\n%s", out)
	}
}

// Nothing is cut out of a list that is empty: the transformation says "substr out of range" in the log of every answer that has no line to put back.
func TestAnEmptyListOfLinesIsNotCutIntoValues(t *testing.T) {
	r := topoRoute(topoFiles(t, topoConfig())["kamailio.cfg"], "route[TOPO_APPEND]")
	i, j := strings.Index(r, `$var(tl) == ""`), strings.Index(r, "s.select")
	if i < 0 || j < 0 || i > j || !strings.Contains(r, "re.subst,/,[ ]*$//") {
		t.Errorf("route[TOPO_APPEND] cuts a list that may be empty:\n%s", r)
	}
}
