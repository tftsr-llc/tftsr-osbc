package render

import (
	"errors"
	"regexp"
	"strings"
	"testing"

	"gogs.tftsr.com/sarman/tftsr-osbc/internal/config"
)

func base() config.Config {
	return config.Config{
		Listen:    config.Listen{Address: "192.0.2.10", UDPPort: 5060, TCPPort: 5060},
		RTPEngine: config.RTPEngine{Socket: "udp:127.0.0.1:22222", MediaAddresses: []string{"127.0.0.1", "fd00:77::5"}},
		Trunks: []config.Trunk{
			{Name: "carrier-a", Host: "203.0.113.5", Port: 5060, Transport: "udp"},
			{Name: "pbx", Host: "pbx.example.com", Port: 5070, Transport: "tcp"},
		},
		Routes: []config.Route{
			{Name: "us", Prefix: "1", Trunk: "carrier-a"},
			{Name: "tollfree", Prefix: "1800", Trunk: "pbx"},
		},
	}
}

// baseV6 is base() for an IPv6 deployment.
func baseV6() config.Config {
	return config.Config{
		Listen:    config.Listen{Address: "2001:db8::10", UDPPort: 5060, TCPPort: 5060},
		RTPEngine: config.RTPEngine{Socket: "udp:127.0.0.1:22222", MediaAddresses: []string{"127.0.0.1", "fd00:77::5"}},
		Trunks:    []config.Trunk{{Name: "v6", Host: "2001:db8::1", Port: 5060, Transport: "udp"}},
		Routes:    []config.Route{{Name: "v6", Prefix: "9", Trunk: "v6"}},
	}
}

func mustRender(t *testing.T, c config.Config) Files {
	t.Helper()
	f, err := Kamailio(c)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestProducesAllFiles(t *testing.T) {
	f := mustRender(t, base())
	for _, name := range []string{"kamailio.cfg", "routes.cfg", "osbc-egress.js"} {
		if strings.TrimSpace(f[name]) == "" {
			t.Errorf("%s is empty", name)
		}
	}
	if len(f) != 3 {
		t.Errorf("unexpected files: %v", keys(f))
	}
}

func keys(f Files) []string {
	var k []string
	for n := range f {
		k = append(k, n)
	}
	return k
}

func TestInvalidConfigRendersNothing(t *testing.T) {
	c := base()
	c.Trunks[0].Host = `h"; exit; "`
	f, err := Kamailio(c)
	if !errors.Is(err, config.ErrInvalid) || f != nil {
		t.Fatalf("want ErrInvalid and no files, got %v, %v", f, err)
	}
}

func TestTLSIsExplicitlyUnsupportedForNow(t *testing.T) {
	c := base()
	c.Trunks[1].Transport = "tls"
	if _, err := Kamailio(c); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("tls trunk: want ErrUnsupported, got %v", err)
	}
	c = base()
	c.Listen.TLSPort = 5061
	if _, err := Kamailio(c); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("tls listener: want ErrUnsupported, got %v", err)
	}
}

func TestDeterministic(t *testing.T) {
	a, b := mustRender(t, base()), mustRender(t, base())
	for n := range a {
		if a[n] != b[n] {
			t.Fatalf("%s differs between renders", n)
		}
	}
}

func TestListenAndRTPEngine(t *testing.T) {
	m := mustRender(t, base())["kamailio.cfg"]
	for _, want := range []string{
		"listen=udp:192.0.2.10:5060",
		"listen=tcp:192.0.2.10:5060",
		`modparam("rtpengine", "rtpengine_sock", "udp:127.0.0.1:22222")`,
		`include_file "routes.cfg"`,
	} {
		if !strings.Contains(m, want) {
			t.Errorf("kamailio.cfg missing %q", want)
		}
	}
	c := base()
	c.Listen.TCPPort = 0
	if strings.Contains(mustRender(t, c)["kamailio.cfg"], "listen=tcp") {
		t.Error("tcp listener rendered although disabled")
	}
}

func TestLongestPrefixFirst(t *testing.T) {
	r := mustRender(t, base())["routes.cfg"]
	i18 := strings.Index(r, `"^[+]?1800[0-9]*$"`)
	i1 := strings.Index(r, `"^[+]?1[0-9]*$"`)
	if i18 < 0 || i1 < 0 || i18 > i1 {
		t.Fatalf("longest prefix must be tested first (1800 at %d, 1 at %d):\n%s", i18, i1, r)
	}
}

func TestDestinations(t *testing.T) {
	r := mustRender(t, base())["routes.cfg"]
	for _, want := range []string{
		`$du = "sip:203.0.113.5:5060;transport=udp";`,
		`$du = "sip:pbx.example.com:5070;transport=tcp";`,
		// the trunk must see its own address in the Request-URI, not the SBC's
		`$ru = "sip:" + $rU + "@203.0.113.5:5060";`,
		`$ru = "sip:" + $rU + "@pbx.example.com:5070";`,
	} {
		if !strings.Contains(r, want) {
			t.Errorf("routes.cfg missing %q", want)
		}
	}
	if !strings.Contains(r, `sl_send_reply("404"`) {
		t.Error("unrouted numbers must get a 404")
	}
}

// Everything that appears between double quotes in generated routing code must
// come from the validated allow-list; this pins the shape so a new template
// cannot quietly interpolate free text.
func TestNoUnexpectedQuotedContent(t *testing.T) {
	r := mustRender(t, base())["routes.cfg"]
	allowed := regexp.MustCompile(`^([0-9a-fA-F:.]*|[a-z][a-z0-9_-]*|\^\[\+\]\?[0-9]+\[0-9\]\*\$|sip:|@[A-Za-z0-9.:\[\]-]+|sip:[A-Za-z0-9.:\[\]-]+;transport=(udp|tcp)|404|No route)$`)
	for _, m := range regexp.MustCompile(`"([^"]*)"`).FindAllStringSubmatch(r, -1) {
		if !allowed.MatchString(m[1]) {
			t.Errorf("unexpected quoted content %q", m[1])
		}
	}
}

func TestEmptyRouteTableStillRenders(t *testing.T) {
	c := base()
	c.Routes = nil
	r := mustRender(t, c)["routes.cfg"]
	if !strings.Contains(r, `sl_send_reply("404"`) {
		t.Error("with no routes every call must be rejected")
	}
}

func TestIPv6ListenAndDestinationAreBracketed(t *testing.T) {
	f := mustRender(t, baseV6())
	if !strings.Contains(f["routes.cfg"], `$du = "sip:[2001:db8::1]:5060;transport=udp";`) {
		t.Errorf("IPv6 trunk destination must be bracketed:\n%s", f["routes.cfg"])
	}
	m := f["kamailio.cfg"]
	for _, want := range []string{"listen=udp:[2001:db8::10]:5060", "listen=tcp:[2001:db8::10]:5060"} {
		if !strings.Contains(m, want) {
			t.Errorf("missing %q in:\n%s", want, m)
		}
	}
}

func TestInDialogRequestsMustBelongToAKnownDialog(t *testing.T) {
	m := mustRender(t, base())["kamailio.cfg"]
	for _, want := range []string{`loadmodule "dialog.so"`, "is_known_dlg()"} {
		if !strings.Contains(m, want) {
			t.Errorf("kamailio.cfg missing %q", want)
		}
	}
	branch := m[strings.Index(m, "if (has_totag())"):]
	// statement forms only: comments in the template mention these names too
	get := strings.Index(branch, "if (!is_known_dlg()) {")
	peer := strings.Index(branch, "route(INDIALOG_PEER);")
	loose := strings.Index(branch, "if (!loose_route()) {")
	pin := strings.Index(branch, "$du = $var(peer);")
	relay := strings.Index(branch, "route(RELAY);")
	// loose_route() applies the request to the dialog (a BYE would end it) through
	// the dialog cookie, so the sender must be authenticated before it runs. It also
	// sets the destination from the sender's Route set, so the pinned next hop must be
	// assigned after it, not before.
	if get < 0 || peer < get || loose < peer || pin < loose || relay < pin {
		t.Fatalf("in-dialog order must be is_known_dlg, route(INDIALOG_PEER), loose_route, pin $du, route(RELAY); got %d %d %d %d %d:\n%s", get, peer, loose, pin, relay, branch)
	}
}

func TestInitialRequestHardening(t *testing.T) {
	m := mustRender(t, base())["kamailio.cfg"]
	for _, want := range []string{
		`remove_hf("Route")`,  // caller-supplied Route set must not be forwarded
		"server_signature=no", // do not advertise the Kamailio version
		"uri == myself",       // the R-URI must address the SBC
		"failure_route[MEDIA_FAIL]",
		"rtpengine_delete()", // media is released when the call fails
		"t_on_failure(\"MEDIA_FAIL\")",
	} {
		if !strings.Contains(m, want) {
			t.Errorf("kamailio.cfg missing %q", want)
		}
	}
}

func TestControlSocketIsExplicit(t *testing.T) {
	if !strings.Contains(mustRender(t, base())["kamailio.cfg"], `modparam("ctl", "binrpc", "unix:/run/kamailio/kamailio_ctl")`) {
		t.Error("ctl socket path must be explicit")
	}
}

func TestInDialogNextHopIsPinnedToStoredPeers(t *testing.T) {
	m := mustRender(t, base())["kamailio.cfg"]
	for _, want := range []string{
		"route[INDIALOG_PEER]",
		`$dlg_var(to_trunk) = $du;`,
		`$dlg_var(to_caller) = $su;`,
		`$ft == $dlg(from_tag)`,
	} {
		if !strings.Contains(m, want) {
			t.Errorf("kamailio.cfg missing %q", want)
		}
	}
	// In the in-dialog branch the peer must be fixed before the request is relayed,
	// so a caller-supplied Route set or Request-URI can never choose the next hop.
	branch := m[strings.Index(m, "if (has_totag())"):]
	peer, relay := strings.Index(branch, "route(INDIALOG_PEER)"), strings.Index(branch, "route(RELAY)")
	if peer < 0 || relay < 0 || peer > relay {
		t.Fatalf("route(INDIALOG_PEER) must precede route(RELAY) in the in-dialog branch:\n%s", branch)
	}
}

func TestMediaFailureRejectsTheCall(t *testing.T) {
	m := mustRender(t, base())["kamailio.cfg"]
	if !strings.Contains(m, `sl_send_reply("503", "Media Unavailable")`) {
		t.Error("an INVITE offer that the media relay cannot take must be rejected with 503, not relayed unanchored")
	}
	if !strings.Contains(m, "isflagset(1)") {
		t.Error("failure_route must only delete media for calls that created a session")
	}
}

// ---- hijack and abuse protections (second security review) -----------------

func TestCallIDReuseIsRejected(t *testing.T) {
	m := mustRender(t, base())["kamailio.cfg"]
	for _, want := range []string{
		`loadmodule "htable.so"`,
		// fixed-length key made of two hashes: no length-based memory abuse, no "a::b" collisions
		`$var(ckey) = $(ci{s.md5}) + "-" + $(ft{s.md5});`,
		// check-and-set under the slot's lock: concurrent INVITEs cannot both pass
		`sht_lock("calls=>$var(ckey)");`,
		`$sht(calls=>$var(ckey)) != $null`,
		`sht_unlock("calls=>$var(ckey)");`,
		`sl_send_reply("482", "Loop Detected")`,
		`$dlg_var(ckey) = $var(ckey);`,
		"event_route[dialog:end]",
	} {
		if !strings.Contains(m, want) {
			t.Errorf("kamailio.cfg missing %q", want)
		}
	}
	if strings.Contains(m, "$sht(calls=>$ci::$ft)") {
		t.Error("raw Call-ID::From-tag keys collide and have no length bound")
	}
	// The slot is taken after routing (an unroutable number is 404 for everyone) and before
	// the dialog and media state exist.
	route := strings.Index(m, "route(DISPATCH);")
	dup := strings.Index(m, `sl_send_reply("482"`)
	dlg := strings.Index(m[route:], "if (!dlg_manage()) {") + route
	if route < 0 || dup < route || dup > dlg {
		t.Errorf("the reuse check must come after route(DISPATCH) and before dlg_manage() on initial INVITEs")
	}
}

func TestCallSlotIsReleasedOnEveryExitPath(t *testing.T) {
	m := mustRender(t, base())["kamailio.cfg"]
	relay := m[strings.Index(m, "route[RELAY] {"):strings.Index(m, "onreply_route[MEDIA_REPLY]")]
	// Both early exits from RELAY (media refused, relay failed) must free the slot, or
	// unauthenticated INVITEs fill shared memory with entries that live for hours.
	if strings.Count(relay, "$sht(calls=>$var(ckey)) = $null;") < 2 {
		t.Errorf("route[RELAY] must release the call slot on the 503 path and on a failed relay:\n%s", relay)
	}
	// Only the first INVITE of a call owns the slot: a failed re-INVITE must not release it.
	if !strings.Contains(relay, "if (is_method(\"INVITE\") && !has_totag()) {\n\t\tt_on_failure(\"MEDIA_FAIL\");") {
		t.Error("the failure route (which releases the slot) must be armed only for the initial INVITE")
	}
}

func TestInDialogRequestsAreBoundToTheirSource(t *testing.T) {
	m := mustRender(t, base())["kamailio.cfg"]
	for _, want := range []string{
		`$dlg_var(caller_ip) = $si;`,
		`$si != $dlg_var(caller_ip)`,
		"route(TRUNK_SOURCE);",
		`sl_send_reply("403", "Forbidden")`,
	} {
		if !strings.Contains(m, want) {
			t.Errorf("kamailio.cfg missing %q", want)
		}
	}
}

func TestOnlyExpectedInDialogMethodsAreRelayed(t *testing.T) {
	m := mustRender(t, base())["kamailio.cfg"]
	if !strings.Contains(m, `is_method("INVITE|ACK|BYE|CANCEL|UPDATE|PRACK|INFO|OPTIONS")`) {
		t.Error("in-dialog requests need a method allow-list (REFER, MESSAGE, NOTIFY, SUBSCRIBE... are not relayed)")
	}
	if strings.Count(m, `remove_hf("Route")`) < 2 {
		t.Error("Route headers must be stripped on in-dialog requests as well as initial ones")
	}
}

func TestMediaPolicyIsFailClosedEverywhere(t *testing.T) {
	m := mustRender(t, base())["kamailio.cfg"]
	for _, want := range []string{
		`is_method("INVITE|UPDATE|PRACK|ACK") && $var(sdp) == 1`, // any SDP, including every multipart type
		"drop;",      // an unanchored provisional reply is dropped, not relayed
		`$ft == $tt`, // a callee tag equal to the caller tag makes direction ambiguous
		`t_on_reply("MEDIA_REPLY")`,
	} {
		if !strings.Contains(m, want) {
			t.Errorf("kamailio.cfg missing %q", want)
		}
	}
	flag := strings.Index(m, "setflag(1)")
	if flag < 200 || !strings.Contains(m[flag-200:flag], "!has_totag()") {
		t.Error("only the initial INVITE may set the media-cleanup flag; a failed re-INVITE must not delete the call's media")
	}
	if strings.Contains(m, "replace-session-connection") {
		t.Error("replace-session-connection is not understood by the pinned RTPEngine")
	}
}

func TestCancelWithoutTransactionGets481(t *testing.T) {
	if !strings.Contains(mustRender(t, base())["kamailio.cfg"], `sl_send_reply("481", "Call/Transaction Does Not Exist")`) {
		t.Error("an unmatched CANCEL must be answered with 481")
	}
}

func TestOperationalSettings(t *testing.T) {
	m := mustRender(t, base())["kamailio.cfg"]
	for _, want := range []string{
		`modparam("tm", "auto_inv_100_reason", "Trying")`,
	} {
		if !strings.Contains(m, want) {
			t.Errorf("kamailio.cfg missing %q", want)
		}
	}
	if strings.Contains(m, "dns_try_ipv6") {
		t.Error("dns_try_ipv6 must only be set for IPv6 listeners")
	}
	if !strings.Contains(mustRender(t, baseV6())["kamailio.cfg"], "dns_try_ipv6=yes") {
		t.Error("an IPv6 listener needs dns_try_ipv6=yes so hostname trunks resolve over IPv6")
	}
}

func TestUnanchoredFinalRepliesNeverCarryTheTrunksMediaAddress(t *testing.T) {
	m := mustRender(t, base())["kamailio.cfg"]
	reply := m[strings.Index(m, "onreply_route[MEDIA_REPLY]"):strings.Index(m, "failure_route[MEDIA_FAIL]")]
	// drop only stops provisional replies; a final reply is forwarded regardless, so its body must be removed.
	if strings.Count(reply, `set_body("v=0\r\no=- 0 0 IN IP4 0.0.0.0\r\ns=-\r\nt=0 0\r\n", "application/sdp");`) < 2 {
		t.Errorf("both the ambiguous-tag and the media-failure paths must replace the body of final replies with a media-less SDP:\n%s", reply)
	}
	if !strings.Contains(reply, `status =~ "^1"`) {
		t.Error("provisional and final replies need different handling")
	}
}

func TestPeerLookupDoesNotTrustPvarNull(t *testing.T) {
	m := mustRender(t, base())["kamailio.cfg"]
	// $var(x) = $null stores 0, so a null check on $var is dead code: test the dialog variables.
	if strings.Contains(m, "$var(peer) == $null") {
		t.Error("$var(peer) == $null can never be true")
	}
	if !strings.Contains(m, "$dlg_var(to_trunk) == $null") || !strings.Contains(m, "$dlg_var(to_caller) == $null") {
		t.Error("the stored peers must be checked for null before use")
	}
}

func TestMalformedInitialInvitesAreRejectedBeforeAnyStateExists(t *testing.T) {
	m := mustRender(t, base())["kamailio.cfg"]
	// An INVITE with no From-tag (or an empty Call-ID) used to leak a call slot for 12 h, because the
	// failure route released a key that was never recorded. Refuse such requests up front.
	for _, want := range []string{
		`$ft == $null || $ft == ""`,
		`$ci =~ "^[ \t]*$"`,
		`sl_send_reply("400", "Bad Request")`,
		"if (!dlg_manage()) {", // a dialog that cannot be created must fail closed, releasing the slot
	} {
		if !strings.Contains(m, want) {
			t.Errorf("kamailio.cfg missing %q", want)
		}
	}
	bad := strings.Index(m, `sl_send_reply("400", "Bad Request")`)
	slot := strings.Index(m, `sht_lock("calls=>$var(ckey)");`)
	if bad < 0 || slot < bad {
		t.Error("the malformed-request check must come before the call slot is taken")
	}
}

func TestSlotsExpireOnTheirOwnAndOutliveTheirDialog(t *testing.T) {
	m := mustRender(t, base())["kamailio.cfg"]
	for _, want := range []string{
		// a slot taken for an INVITE that never becomes a call dies after minutes, not hours
		`$shtex(calls=>$var(ckey)) = 420;`,
		// and is extended once the call is established
		"event_route[dialog:start]",
		`$shtex(calls=>$dlg_var(ckey)) = 46800;`,
		// in-dialog traffic must not stretch the dialog past the slot
		`modparam("dialog", "timeout_noreset", 1)`,
		`modparam("dialog", "default_timeout", 43200)`,
		`autoexpire=46800`,
	} {
		if !strings.Contains(m, want) {
			t.Errorf("kamailio.cfg missing %q", want)
		}
	}
}

func TestCallersOwnRetransmissionIsAbsorbedNotRefused(t *testing.T) {
	m := mustRender(t, base())["kamailio.cfg"]
	// The slot remembers the owning INVITE's Via branch; a retransmission carries the same branch and
	// is absorbed, instead of getting a stateless 482 that makes the UA abandon a call that succeeds.
	for _, want := range []string{
		`$sht(calls=>$var(ckey)) = $via0(branch);`,
		`$sht(calls=>$var(ckey)) == $via0(branch)`,
	} {
		if !strings.Contains(m, want) {
			t.Errorf("kamailio.cfg missing %q", want)
		}
	}
}

func TestReplacementSDPIsWellFormed(t *testing.T) {
	m := mustRender(t, base())["kamailio.cfg"]
	// RFC 4566 requires an o= line; there are deliberately no media lines and no c= line.
	want := `set_body("v=0\r\no=- 0 0 IN IP4 0.0.0.0\r\ns=-\r\nt=0 0\r\n", "application/sdp");`
	if strings.Count(m, want) < 2 {
		t.Errorf("both replacement paths must use a media-less SDP with an o= line (%q)", want)
	}
}

func TestForgedRepliesThatMatchNoTransactionAreDropped(t *testing.T) {
	m := mustRender(t, base())["kamailio.cfg"]
	// Without this the SBC relays any reply it is sent, with attacker-written content, from its own address.
	if !strings.Contains(m, "\tif (!t_check_trans()) {\n\t\troute(LATE_REPLY);") || strings.Index(m, "reply_route {") > strings.Index(m, "\tif (!t_check_trans()) {\n\t\troute(LATE_REPLY);") {
		t.Errorf("a reply that matches no transaction must be dropped:\n%s", m)
	}
}

func TestInitialInviteViaBranchIsValidated(t *testing.T) {
	m := mustRender(t, base())["kamailio.cfg"]
	// The call slot stores the Via branch: an empty one stores nothing (no slot), and an
	// oversized one is attacker-sized shared memory. RFC 3261 requires the magic cookie.
	for _, want := range []string{
		`$via0(branch) == $null`,
		`$via0(branch) == ""`,
		`$(via0(branch){s.substr,0,7}) != "z9hG4bK"`,
		`$(via0(branch){s.len}) > 128`,
	} {
		if !strings.Contains(m, want) {
			t.Errorf("kamailio.cfg missing %q", want)
		}
	}
	bad := strings.Index(m, `$via0(branch) == $null`)
	slot := strings.Index(m, `sht_lock("calls=>$var(ckey)");`)
	if bad < 0 || slot < bad {
		t.Error("the branch check must come before the call slot is taken")
	}
}

func TestSlotTimingsLeaveAMargin(t *testing.T) {
	m := mustRender(t, base())["kamailio.cfg"]
	for _, want := range []string{
		// the INVITE transaction lives at most 300 s (the ring time) and starts after the offer; the slot lasts ring + 120 s
		`modparam("tm", "max_inv_lifetime", 300000)`,
		`$shtex(calls=>$var(ckey)) = 420;`,
		// an answered call must be ACKed within a minute, so the dialog timer cannot start long after the slot was extended
		`modparam("dialog", "noack_timeout", 60)`,
	} {
		if !strings.Contains(m, want) {
			t.Errorf("kamailio.cfg missing %q", want)
		}
	}
	if strings.Contains(m, "a slot always outlives its dialog and a still-running call can never lose its slot") {
		t.Error("the comment overclaims; state the actual margins")
	}
}

// ---- sixth security review ---------------------------------------------------

func TestRingAndCallLimitsAreConfigurable(t *testing.T) {
	m := mustRender(t, base())["kamailio.cfg"]
	for _, want := range []string{
		`modparam("tm", "fr_inv_timer", 300000)`,       // milliseconds
		`modparam("tm", "max_inv_lifetime", 300000)`,   // milliseconds
		`modparam("dialog", "early_timeout", 360)`,     // seconds: ring + 60
		`$shtex(calls=>$var(ckey)) = 420;`,             // seconds: ring + 120
		`modparam("dialog", "default_timeout", 43200)`, // seconds
		`$shtex(calls=>$dlg_var(ckey)) = 46800;`,       // seconds: call cap + 1 h
		`autoexpire=46800`,
	} {
		if !strings.Contains(m, want) {
			t.Errorf("default timers: kamailio.cfg missing %q", want)
		}
	}
	c := base()
	c.Timers = config.Timers{RingSeconds: 600, MaxCallSeconds: 86400}
	m = mustRender(t, c)["kamailio.cfg"]
	for _, want := range []string{
		`modparam("tm", "fr_inv_timer", 600000)`,
		`modparam("tm", "max_inv_lifetime", 600000)`,
		`modparam("dialog", "early_timeout", 660)`,
		`$shtex(calls=>$var(ckey)) = 720;`,
		`modparam("dialog", "default_timeout", 86400)`,
		`$shtex(calls=>$dlg_var(ckey)) = 90000;`,
		`autoexpire=90000`,
	} {
		if !strings.Contains(m, want) {
			t.Errorf("custom timers: kamailio.cfg missing %q", want)
		}
	}
}

func TestViaCookieIsCaseSensitive(t *testing.T) {
	m := mustRender(t, base())["kamailio.cfg"]
	// =~ is case-insensitive in Kamailio, so Z9HG4BK would pass a regex check.
	if !strings.Contains(m, `$(via0(branch){s.substr,0,7}) != "z9hG4bK"`) {
		t.Error("the magic cookie must be compared case-sensitively")
	}
	if strings.Contains(m, `=~ "^z9hG4bK.")`) {
		t.Error("the case-insensitive regex check must be gone")
	}
}

func TestMediaRelayRecoversQuicklyAndCannotStallEveryWorker(t *testing.T) {
	m := mustRender(t, base())["kamailio.cfg"]
	for _, want := range []string{
		// with ping_interval above 0 the module only re-enables a node when it pings; the default is 60 s
		`modparam("rtpengine", "ping_interval", 3)`,
		// each hung command blocks a worker for tout x retr; the default 5 s x 4 workers stalls all signalling
		`modparam("rtpengine", "rtpengine_retr", 2)`,
		"children=16",
	} {
		if !strings.Contains(m, want) {
			t.Errorf("kamailio.cfg missing %q", want)
		}
	}
	if strings.Contains(m, `modparam("rtpengine", "rtpengine_disable_tout"`) {
		t.Error("rtpengine_disable_tout is ineffective while ping_interval is set; do not pretend it works")
	}
}

func TestRelayFailureReleasesTheMediaSession(t *testing.T) {
	m := mustRender(t, base())["kamailio.cfg"]
	relay := m[strings.Index(m, "route[RELAY] {"):strings.Index(m, "# A reply that matches none")]
	fail := relay[strings.Index(relay, "if (!t_relay()) {"):]
	if !strings.Contains(fail, "rtpengine_delete();") {
		t.Errorf("a failed t_relay (for example an unresolvable trunk) must delete the offer's RTPEngine session:\n%s", fail)
	}
}

func TestMissingContactAndUnprintableCallIDAreBadRequests(t *testing.T) {
	m := mustRender(t, base())["kamailio.cfg"]
	for _, want := range []string{
		`$hdr(Contact) == $null`,
		`$ci =~ "[^!-~]"`,
	} {
		if !strings.Contains(m, want) {
			t.Errorf("kamailio.cfg missing %q", want)
		}
	}
	if strings.Contains(m[strings.Index(m, "if (!dlg_manage()) {"):strings.Index(m, "$dlg_var(ckey) = $var(ckey);")], `"Server Error"`) && !strings.Contains(m, `$hdr(Contact) == $null`) {
		t.Error("a missing Contact is the caller's fault: 400, not 500")
	}
}

func TestCancelNeverTouchesTheMediaSession(t *testing.T) {
	m := mustRender(t, base())["kamailio.cfg"]
	relay := m[strings.Index(m, "route[RELAY] {"):strings.Index(m, "# A reply that matches none")]
	// A CANCEL that crosses the answer would delete the media of the call that was just answered; the
	// failure route (487) already releases media for calls that really end.
	if strings.Contains(relay, "BYE|CANCEL") || strings.Contains(relay, "CANCEL|BYE") {
		t.Error("CANCEL must not share a branch with BYE: only BYE releases the media session")
	}
	if i := strings.Index(relay, "# Only BYE releases"); i < 0 || !strings.Contains(relay[i:i+600], `rtpengine_manage("replace-origin ICE=remove")`) {
		t.Error("the media release must sit under the BYE-only comment")
	}
	if !strings.Contains(relay, `is_method("BYE")`) {
		t.Error("BYE must still release the media session")
	}
}

// ---- seventh security review: the media paths are explicit ------------------------

func relaySection(m string) string {
	return m[strings.Index(m, "route[RELAY] {"):strings.Index(m, "# A reply that matches none")]
}

func replySection(m string) string {
	return m[strings.Index(m, "onreply_route[MEDIA_REPLY]"):strings.Index(m, "failure_route[MEDIA_FAIL]")]
}

func TestSDPDetectionIsStructuralNotAListOfSpellings(t *testing.T) {
	m := mustRender(t, base())["kamailio.cfg"]
	sec := m[strings.Index(m, "route[HAS_SDP] {"):strings.Index(m, "route[RELAY] {")]
	for _, want := range []string{
		`has_body("application/sdp")`,
		`$rb =~ "application/sdp"`, // the word anywhere in the body, whatever the part header looks like
		`$cT =~ "application/sdp"`,
		`$cT == $null`,
		`$cT =~ ","`,
		`$(hdr(Content-Type)[1]) != $null`,
		`$(cT{s.encode.hexa}) =~ "^(..)*00"`,
		`$var(bodyhex) =~ "^(..)*00"`,                                     // POSIX regex is blind past a NUL
		`(49|69)(4e|6e)(20|09)+(49|69)(50|70)(34|36)`,                     // every SDP has IN IP4/IN IP6 in its c= and o= lines
		`$var(bodyhex) =~ "^((..)*(0a|0d|20|09))?763d30(0d|0a)"`,          // an SDP's own first line, after CR/space/tab too
		`763d30(..)*(0a|0d|20|09)763d30(0d|0a)`,                           // two of them: refuse, RTPEngine rewrites only the first
		`content-transfer-encoding[ \t]*:[ \t]*(base64|quoted-printable)`, // an encoded SDP cannot be anchored: refused
		`$(hdr(Content-Encoding)[1]) != $null`,
		`$hdr(Content-Encoding)`,
		`$hdr(e)`,
		`$rb =~ "application/sdp.*application/sdp"`, // RTPEngine rewrites only the first SDP part
	} {
		if !strings.Contains(sec, want) {
			t.Errorf("HAS_SDP missing %q", want)
		}
	}
	if strings.Contains(sec, `multipart/`) {
		t.Error("HAS_SDP must not depend on how the multipart type is spelled")
	}
	if !strings.Contains(m, `$var(multisdp) == 1`) {
		t.Error("a message with several SDP parts must be refused")
	}
}

func TestABodyWithoutSDPIsNotHandedToTheMediaRelay(t *testing.T) {
	m := mustRender(t, base())["kamailio.cfg"]
	relay := relaySection(m)
	// An INVITE with only a PIDF-LO (NENA, late offer) has no media to anchor; sending it to RTPEngine gave 503.
	if !strings.Contains(relay, `is_method("INVITE|UPDATE|PRACK|ACK") && $var(sdp) == 1`) {
		t.Errorf("only a message that carries an SDP goes to the media relay:\n%s", relay)
	}
	if strings.Contains(relay, `is_method("INVITE|UPDATE|PRACK|ACK") && has_body()`) {
		t.Error("has_body() sends non-SDP bodies to RTPEngine")
	}
}

func TestErrorRepliesNeverReachRtpengineManage(t *testing.T) {
	m := mustRender(t, base())["kamailio.cfg"]
	reply := replySection(m)
	cut := strings.Index(reply, `status =~ "^[3-9]"`)
	manage := strings.Index(reply, "rtpengine_manage(")
	if cut < 0 || manage < 0 || cut > manage {
		t.Fatalf("rtpengine_manage deletes the whole call on any reply of 300 or more that has a body, so error replies must be handled before it:\n%s", reply)
	}
	if !strings.Contains(reply[cut:manage], "set_body(") {
		t.Error("an error reply's SDP must be replaced, not anchored and not relayed raw")
	}
}

func TestALateAnswerIsTiedToTheTransactionTheSBCAlreadyAnswered(t *testing.T) {
	m := mustRender(t, base())["kamailio.cfg"]
	reply := replySection(m)
	for _, want := range []string{
		"$dlg_var(a_cseq) = $cs;",
		"$dlg_var(a_via) = ",
	} {
		if !strings.Contains(reply, want) {
			t.Errorf("the accepted 2xx must be recorded (%q)", want)
		}
	}
	late := m[strings.Index(m, "route[LATE_REPLY] {"):strings.Index(m, "onreply_route[MEDIA_REPLY]")]
	for _, want := range []string{
		"$cs == $dlg_var(a_cseq)",      // a stale or invented CSeq is dropped
		"$var(sig) == $dlg_var(a_via)", // the exact Via the SBC saw: no rewriting of received/rport to steer the reply
		"route(TRUNK_SOURCE);",
		`($dlg(state) == 3 || $dlg(state) == 4)`,
	} {
		if !strings.Contains(late, want) {
			t.Errorf("LATE_REPLY missing %q:\n%s", want, late)
		}
	}
	for _, bad := range []string{"$via1(received) == $dlg_var(caller_ip)", "$via1(host) == $dlg_var(caller_ip)"} {
		if strings.Contains(late, bad) {
			t.Errorf("string comparison of Via addresses breaks for IPv6 (brackets, compression): %q", bad)
		}
	}
}

func TestTrunkSourceAddressesComeFromConfiguration(t *testing.T) {
	c := base()
	c.Trunks[1].Sources = []string{"198.51.100.9"}
	f := mustRender(t, c)
	r, m := f["routes.cfg"], f["kamailio.cfg"]
	for _, want := range []string{
		"route[TRUNK_SOURCE] {",
		`if ($dlg_var(trunk_id) == "carrier-a") {`,
		`if ($si == "203.0.113.5") {`,
		`if ($dlg_var(trunk_id) == "pbx") {`,
		`if ($si == "198.51.100.9") {`,
		"$var(trunksrc) = 1;",
	} {
		if !strings.Contains(r, want) {
			t.Errorf("routes.cfg missing %q:\n%s", want, r)
		}
	}
	if !strings.Contains(m, `$dlg_var(trunk_id) = $var(trunkid);`) || !strings.Contains(m, `$dlg_var(trunk_dyn) = $var(trunkdyn);`) {
		t.Error("the trunk's identity and whether it may be pinned dynamically must be stored in the dialog")
	}
	// a hostname trunk WITHOUT sources is the only kind pinned from its first reply
	c2 := base()
	r2 := mustRender(t, c2)["routes.cfg"]
	if !strings.Contains(r2, `$var(trunkdyn) = 1;`) {
		t.Errorf("a hostname trunk with no sources is pinned from its first reply:\n%s", r2)
	}
	if !strings.Contains(r, `$var(trunkdyn) = 0;`) {
		t.Error("a trunk with configured sources is never pinned dynamically")
	}
	reply := replySection(m)
	if !strings.Contains(reply, `$dlg_var(trunk_dyn) == 1`) || !strings.Contains(reply, `status != 100`) {
		t.Errorf("the dynamic pin applies only to trunks marked dynamic and never to a 100 Trying:\n%s", reply)
	}
}

func TestIPv6TrunkAddressesAreCanonicalInTheGeneratedConfig(t *testing.T) {
	c := baseV6()
	c.Trunks[0].Host = "FD00:77::30"
	c.Trunks[0].Sources = []string{"2001:DB8:0:0:0:0:0:31", "FD00:77:0:0:0:0:0:30"}
	c.Listen.Address = "FD00:77::10"
	f := mustRender(t, c)
	r := f["routes.cfg"]
	for _, want := range []string{`$si == "2001:db8::31"`, `$si == "fd00:77::30"`, `$du = "sip:[fd00:77::30]:5060;transport=udp"`} {
		if !strings.Contains(r, want) {
			t.Errorf("routes.cfg must carry the canonical form Kamailio reports (%q):\n%s", want, r)
		}
	}
	if strings.Contains(r, "FD00") || strings.Contains(r, "2001:DB8") {
		t.Error("non-canonical IPv6 text must never reach the generated config")
	}
	if !strings.Contains(f["kamailio.cfg"], "listen=udp:[fd00:77::10]:5060") {
		t.Errorf("listener address must be canonical too:\n%s", f["kamailio.cfg"])
	}
}

func TestIdentityValuesAreCheckedForNulAndControlBytes(t *testing.T) {
	m := mustRender(t, base())["kamailio.cfg"]
	// re.subst returns its input unchanged when nothing matches (an empty C string after a leading NUL),
	// so a length comparison misses a leading NUL. The hex form shows every byte.
	for _, name := range []string{"ci", "hdr(From)", "hdr(To)", "hdr(Contact)", "ru"} {
		want := "$(" + name + "{s.len}) > 1024 || $(" + name + `{s.encode.hexa}) =~ "^(..)*00"`
		if !strings.Contains(m, want) {
			t.Errorf("kamailio.cfg missing %q", want)
		}
	}
	for _, name := range []string{"hdr(From)", "hdr(To)", "hdr(Contact)", "ru"} {
		if !strings.Contains(m, name+` =~ "[\x01-\x08\x0b\x0c\x0e-\x1f\x7f]"`) && !strings.Contains(m, "$"+name+` =~ "[\x01-\x08\x0b\x0c\x0e-\x1f\x7f]"`) {
			t.Errorf("control bytes in %s must be refused (they reach PSAP caller-name display)", name)
		}
	}
	if strings.Contains(m, "re.subst,/.$/Z/") {
		t.Error("the re.subst length trick is bypassable and must be gone")
	}
}

func TestContactMustBeOneSingleUri(t *testing.T) {
	m := mustRender(t, base())["kamailio.cfg"]
	for _, want := range []string{
		`$hdr(Contact) == $null || $(hdr(Contact)[1]) != $null`, // exactly one Contact header
		`$var(c) = $(hdr(Contact){re.subst,/"([^"\\]|\\.)*"//g});`,
		`$var(c) =~ "^[ \t]*\*"`, // Contact: *
		`$var(c) =~ ","`,         // a list
		`!($var(c) =~ "(sips?|tel):")`,
	} {
		if !strings.Contains(m, want) {
			t.Errorf("kamailio.cfg missing %q", want)
		}
	}
}

func TestQuotedStringsWithEscapesDoNotConfuseTheFromCheck(t *testing.T) {
	m := mustRender(t, base())["kamailio.cfg"]
	want := `$var(fromparams) = $(hdr(From){re.subst,/"([^"\\]|\\.)*"//g}{re.subst,/<[^>]*>//g});`
	if !strings.Contains(m, want) {
		t.Errorf("a legal escaped quote in a display name must not be taken for a second tag:\n%q", want)
	}
}

func TestTCPConnectionsOutliveTheCallCap(t *testing.T) {
	m := mustRender(t, base())["kamailio.cfg"]
	if !strings.Contains(m, "tcp_connection_lifetime=46800") {
		t.Error("a quiet TCP call must still receive the trunk's BYE: lifetime = call cap + 1 h")
	}
	c := base()
	c.Timers.MaxCallSeconds = 86400
	if !strings.Contains(mustRender(t, c)["kamailio.cfg"], "tcp_connection_lifetime=90000") {
		t.Error("the TCP lifetime follows the configured call cap")
	}
}

func TestFailedLateOfferCallsReleaseTheirMedia(t *testing.T) {
	m := mustRender(t, base())["kamailio.cfg"]
	fail := m[strings.Index(m, "failure_route[MEDIA_FAIL] {"):strings.Index(m, "# The call is established")]
	if !strings.Contains(fail, `isflagset(1) || $dlg_var(media) == "1"`) {
		t.Errorf("a call whose media was created by its INVITE must be released when it fails:\n%s", fail)
	}
	reply := replySection(m)
	// A late-offer call's media is created by a reply, and RTPEngine knows it by the callee's tag: a delete
	// sent from the failure route (the request's From-tag) matches nothing. The reply route sends it with the
	// reply's orientation.
	if !strings.Contains(reply, `status =~ "^[3-9]" && is_method("INVITE") && $cs == $dlg_var(init_cseq) && $dlg_var(media) == "2"`) {
		t.Errorf("a refused late-offer first INVITE must delete its session from the reply route:\n%s", reply)
	}
	if !strings.Contains(reply, `$dlg_var(media) = "2";`) || !strings.Contains(reply, "$cs == $dlg_var(init_cseq)") {
		t.Errorf("an anchored reply to the first INVITE must mark the call as holding a media session (has_totag() in a reply describes the reply, not the request):\n%s", reply)
	}
	if !strings.Contains(m, "$dlg_var(init_cseq) = $cs;") {
		t.Error("the first INVITE's CSeq must be recorded when the dialog is created")
	}
}

func TestALateAnswerReplaysTheSDPAlreadyRelayedAndTouchesNoMediaState(t *testing.T) {
	m := mustRender(t, base())["kamailio.cfg"]
	// RTPEngine is not idempotent for a repeated offer or answer (every copy got a new port), so a
	// retransmitted 2xx replays the exact SDP the caller was already given. msg_apply_changes()
	// (textopsx) makes the rewritten body readable.
	if !strings.Contains(m, `loadmodule "textopsx.so"`) {
		t.Error("textopsx is needed for msg_apply_changes()")
	}
	reply := replySection(m)
	for _, want := range []string{"msg_apply_changes()", "$dlg_var(a_sdp) = $rb;", "$dlg_var(a_ct) = $cT;", "$(rb{s.len}) <= 8192", "$dlg_var(a_sdp) = $null;"} {
		if !strings.Contains(reply, want) {
			t.Errorf("the relayed 2xx's SDP must be stored (%q):\n%s", want, reply)
		}
	}
	late := m[strings.Index(m, "route[LATE_REPLY] {"):strings.Index(m, "onreply_route[MEDIA_REPLY]")]
	if !strings.Contains(late, `set_body("$dlg_var(a_sdp)", "$dlg_var(a_ct)");`) {
		t.Errorf("LATE_REPLY must replay the stored SDP:\n%s", late)
	}
	if strings.Contains(late, "rtpengine_") {
		t.Error("a retransmission must not call the media relay at all: it moves media (late offer) or rewinds it (stale copies)")
	}
	if strings.Contains(m, "lateoffer_cseq") {
		t.Error("the late-offer bookkeeping is not needed any more")
	}
}

func TestFailClosedSDPDetectionAndLateOfferReleaseAndTCPLimits(t *testing.T) {
	m := mustRender(t, base())["kamailio.cfg"]
	for _, want := range []string{
		`$cT == $null || $cT =~ "application/sdp" || $cT =~ ","`, // an unparseable Content-Type must still count as SDP
		`$(hdr(Content-Type)[1]) != $null`,                       // so must a second Content-Type header
		`$dlg_var(m_tag) = $tt;`,                                 // a late-offer session is released under the tag it was created with
		`rtpengine_delete("from-tag=$dlg_var(m_tag) to-tag=$ft");`,
		`rtpengine_delete("call-id=$dlg(callid) from-tag=$dlg_var(m_tag)");`, // dialog:end backstop
		`tcp_max_connections=4096`,
		`tcp_accept_iplimit=64`,
		`$tt == $dlg_var(a_tt)`, // in-transaction retransmission replays instead of re-anchoring
	} {
		if !strings.Contains(m, want) {
			t.Errorf("missing %q", want)
		}
	}
}

func TestAddressChecksRunInTheScriptEngineAndFailClosed(t *testing.T) {
	f := mustRender(t, base())
	m := f["kamailio.cfg"]
	// Kamailio transformations (re.subst, s.encode.hexa) fail on 8 KB / 32 KB inputs and a failed assignment
	// stores 0, which switches every later regex off: the address checks must not be built on them.
	for _, name := range []string{"SDP_PRECHECK", "SDP_EGRESS"} {
		sec := m[strings.Index(m, "route["+name+"] {"):]
		sec = sec[:strings.Index(sec, "\n}\n")]
		if strings.Contains(sec, "re.subst") || strings.Contains(sec, "encode.hexa") {
			t.Errorf("%s must not use transformations:\n%s", name, sec)
		}
		if !strings.Contains(sec, "$var(egress) = 1;") || strings.Index(sec, "$var(egress) = 1;") > strings.Index(sec, "jsdt_run(") {
			t.Errorf("%s must refuse by default and let the script clear it:\n%s", name, sec)
		}
		if !strings.Contains(sec, "$(rb{s.len}) >= 32000") {
			t.Errorf("%s must refuse bodies too large to examine:\n%s", name, sec)
		}
	}
	for _, want := range []string{`loadmodule "app_jsdt.so"`, `modparam("app_jsdt", "load", "` + EgressJSPath + `")`, `jsdt_run("osbc_pre")`, `jsdt_run("osbc_post")`} {
		if !strings.Contains(m, want) {
			t.Errorf("missing %q", want)
		}
	}
	if !strings.Contains(m[strings.Index(m, "route[HAS_SDP] {"):strings.Index(m, "route[SDP_PRECHECK] {")], "$(rb{s.len}) >= 32000") {
		t.Error("HAS_SDP must refuse by size before the hex transform can fail silently")
	}
	js := f["osbc-egress.js"]
	for _, want := range []string{`var ADV4 = {"0.0.0.0":true,"127.0.0.1":true}`, `"fd00:77:0:0:0:0:0:5":true`, `bodyBytes()`, `$var(egressfix)`, `\u0000`, `/^a=fingerprint:/i`, `msrps?:`, `function osbc_pre()`, `function osbc_post()`} {
		if !strings.Contains(js, want) {
			t.Errorf("osbc-egress.js missing %q", want)
		}
	}
	rel := m[strings.Index(m, "route[RELAY] {"):]
	rel = rel[:strings.Index(rel, "\n}\n")]
	if strings.Index(rel, "route(SDP_PRECHECK);") > strings.Index(rel, `rtpengine_manage("replace-origin ICE=remove")`) {
		t.Error("the pre-check must run before rtpengine_manage: a refusal after it leaves the relay's media state out of step")
	}
	if !strings.Contains(rel, "msg_apply_changes()") || !strings.Contains(rel, "route(SDP_EGRESS);") {
		t.Error("requests must be checked after rtpengine_manage")
	}
	if !strings.Contains(rel, `} else if ($(rb{s.len}) > 0 && $var(cxl) != 1) {`) {
		t.Error("a body the screens judged not to be SDP must still be checked, for every method but a CANCEL that matches an INVITE transaction (tm never forwards its body)")
	}
	// msg_apply_changes() fails once record_route() has added its lump, so the Record-Route is added last
	if strings.Index(m, "record_route();") < strings.Index(m, "route(SDP_EGRESS);") || strings.Count(m, "record_route();") != 1 {
		t.Error("record_route() must come once, after the egress check")
	}
	if !strings.Contains(m[strings.Index(m, "reply_route {"):strings.Index(m, "reply_route {")+700], "$rb == $null") {
		t.Error("an unparseable reply ($rb is $null) must be dropped, not relayed unchecked")
	}
	if !strings.Contains(m[strings.Index(m, "route[SDP_PRECHECK] {"):], `$(hdr(Content-Length)[1]) != $null`) {
		t.Error("two Content-Length headers must be refused")
	}
	reply := replySection(m)
	if !strings.Contains(reply, "route(SDP_EGRESS);") || !strings.Contains(reply, `rtpengine_delete("from-tag=$tt to-tag=$ft");`) {
		t.Errorf("replies must be checked, and a first-INVITE session a failed reply created must be deleted:\n%s", reply)
	}
	late := m[strings.Index(m, "route[LATE_REPLY] {"):strings.Index(m, "onreply_route[MEDIA_REPLY]")]
	if !strings.Contains(late, "route(NONSDP_CHECK);") {
		t.Error("a retransmitted 2xx whose body is not SDP must be checked too")
	}
}

func TestMediaAddressesComeFromConfiguration(t *testing.T) {
	c := base()
	c.RTPEngine.MediaAddresses = []string{"198.51.100.7", "2001:db8::7"}
	js := mustRender(t, c)["osbc-egress.js"]
	if !strings.Contains(js, `"198.51.100.7":true`) || !strings.Contains(js, `"2001:db8:0:0:0:0:0:7":true`) || strings.Contains(js, `"127.0.0.1"`) {
		t.Errorf("the advertised addresses must be rendered from the configuration:\n%s", js)
	}
	c.RTPEngine.MediaAddresses = nil
	if _, err := Kamailio(c); err == nil {
		t.Error("a config without media addresses must not render")
	}
}
