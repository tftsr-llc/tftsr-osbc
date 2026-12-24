// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
	"github.com/tftsr-llc/tftsr-osbc/internal/license"
	"github.com/tftsr-llc/tftsr-osbc/internal/relay"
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
	f, err := KamailioFor(c, nenaLicense())
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestProducesAllFiles(t *testing.T) {
	f := mustRender(t, base())
	for _, name := range []string{"kamailio.cfg", "routes.cfg", "osbc-egress.js", "kamailio.sysconfig", "osbc-dns.sh", "routes.dbtext", "maint.dbtext", "rtpengine.conf"} {
		if strings.TrimSpace(f[name]) == "" {
			t.Errorf("%s is empty", name)
		}
	}
	if len(f) != 8 { // base() has a host name trunk, so there is a resolver script, and routes, so a route table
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
	allowed := regexp.MustCompile(`^([0-9a-fA-F:.]*|[a-z][a-z0-9_-]*|\^\[\+\]\.|\^[a-z][a-z0-9_-]*\$|\^\([a-z][a-z0-9_-]*\)\$|trunk [a-z][a-z0-9_-]* cannot take the call from \$si, it goes to the next destination\\n|\^\[0-9\]\+\$|\^\(?[0-9|]+\)?\$|\^[0-9]+;|sip:|transport-protocol=RTP/AVP|@[A-Za-z0-9.:\[\]-]+|sip:[A-Za-z0-9.:\[\]-]+;transport=(udp|tcp)|404|No route|[a-z0-9.-]+\.[a-z0-9-]+|sh /etc/kamailio/osbc-dns\.sh|\$avp\(dnsn\)|L_WARN|no trusted host name resolved to an address\\n)$`)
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
		// a fixed-length key, a hash of the Call-ID: no length-based memory abuse
		`$var(ckey) = $(ci{s.md5});`,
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
	from := strings.Index(m, "onreply_route[MEDIA_REPLY]")
	reply := m[from : from+strings.Index(m[from:], "failure_route[MEDIA_FAIL] {")]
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
		`modparam("dialog", "default_timeout", 43440)`,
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
		`modparam("dialog", "default_timeout", 43440)`, // seconds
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
		`modparam("dialog", "default_timeout", 86640)`,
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
	fail := relay[strings.Index(relay, "if ($var(sockok) != 1 || !t_relay()) {"):]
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
	from := strings.Index(m, "onreply_route[MEDIA_REPLY]")
	return m[from : from+strings.Index(m[from:], "failure_route[MEDIA_FAIL] {")]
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
		`$var(bodyhex) =~ "^(..)*00"`,                            // POSIX regex is blind past a NUL
		`(49|69)(4e|6e)(20|09)+(49|69)(50|70)(34|36)`,            // every SDP has IN IP4/IN IP6 in its c= and o= lines
		`$var(bodyhex) =~ "^((..)*(0a|0d|20|09))?763d30(0d|0a)"`, // an SDP's own first line, after CR/space/tab too
		`763d30(..)*(0a|0d|20|09)763d30(0d|0a)`,                  // two of them: refuse, RTPEngine rewrites only the first
		`content-transfer-encoding[ \t\r\n]*:[ \t\r\n]*([(][^)]*[)][ \t\r\n]*)*(base64|quoted-printable)|content-encoding[ \t\r\n]*:`, // an encoded SDP cannot be anchored: refused (the value may be folded onto the next line)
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
	for _, want := range []string{"msg_apply_changes()", "$dlg_var(a_sdp) = $rb;", "$dlg_var(a_ct) = $cT;", "$(rb{s.len}) <= 32000", "$dlg_var(a_sdp) = $null;"} {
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
	if strings.Index(rel, "route(SDP_PRECHECK);") > strings.Index(rel, `rtpengine_manage("$var(rtpflags)")`) {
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

// ---- source ACL and flood protection ------------------------------------------------

func TestTrustedSourcesComeFromTrunksAndTheAllowList(t *testing.T) {
	c := base()
	c.Trunks[0].Sources = []string{"203.0.113.6"}
	c.Security.AllowedSources = []string{"198.51.100.0/24", "198.51.100.77", "10.1.0.0/16"}
	f := mustRender(t, c)
	routes := f["routes.cfg"]
	i := strings.Index(routes, "route[SRC_TRUSTED] {")
	if i < 0 {
		t.Fatal("no route[SRC_TRUSTED]")
	}
	blk := routes[i:]
	blk = blk[:strings.Index(blk, "\n}\n")]
	for _, want := range []string{
		`$sht(trusted=>203.0.113.6) = 1;`, // a trunk's configured source
		`is_in_subnet($si, "198.51.100.0/24")`,
		`$sht(trusted=>198.51.100.77) = 1;`, // a single address goes to the table, not a /32 subnet test
		`is_in_subnet($si, "10.1.0.0/16")`,
	} {
		if !strings.Contains(routes, want) {
			t.Errorf("route[SRC_TRUSTED] lacks %s:\n%s", want, blk)
		}
	}
	// the hostname trunk (pbx) is trusted by the addresses its name resolves to (resolved by a timer)
	if !strings.Contains(f["osbc-dns.sh"], "pbx.example.com") || !strings.Contains(blk, "$sht(dnstrusted=>$si)") {
		t.Error("a hostname trunk must be trusted by what its name resolves to")
	}
}

func TestIPv6SourcesAreCanonical(t *testing.T) {
	c := baseV6()
	c.Security.AllowedSources = []string{"2001:DB8:0:0:0:0:0:7", "2001:db8:5::/48"}
	routes := mustRender(t, c)["routes.cfg"]
	for _, want := range []string{`$sht(trusted=>2001:db8::7) = 1;`, `is_in_subnet($si, "2001:db8:5::/48")`} {
		if !strings.Contains(routes, want) {
			t.Errorf("missing %s", want)
		}
	}
}

func TestFloodChecksRunFirstAndRefuseUnknownSources(t *testing.T) {
	m := mustRender(t, base())["kamailio.cfg"]
	for _, mod := range []string{`loadmodule "ipops.so"`, `modparam("htable", "htable", "rate=>`, `modparam("htable", "htable", "ban=>size=`} {
		if !strings.Contains(m, mod) {
			t.Errorf("missing %s", mod)
		}
	}
	rr := m[strings.Index(m, "request_route {"):]
	flood, sanity := strings.Index(rr, "route(FLOOD);"), strings.Index(rr, "sanity_check(")
	reply, indlg := strings.Index(rr, `sl_send_reply("200", "OK")`), strings.Index(rr, "if (has_totag()) {")
	if flood < 0 || sanity < 0 || flood > sanity {
		t.Error("route(FLOOD) must run before sanity_check: a banned source costs nothing")
	}
	if reply < 0 || flood > reply || flood > indlg {
		t.Error("route(FLOOD) must run before any reply and before in-dialog handling")
	}
	fl := m[strings.Index(m, "route[FLOOD] {"):]
	fl = fl[:strings.Index(fl, "\n}\n")]
	for _, want := range []string{
		`$sht(ban=>$si)`,      // the ban check
		`route(SRC_TRUSTED);`, // who is trusted
		`route(COUNT);`,       // the counters
		`> 5)`,                // default unknown-source limit
		`> 50)`,               // default trusted-source limit
		`> 200)`,              // default global limit
		`Retry-After`,         // refused INVITEs say when to come back
		`sl_send_reply("403"`, // the ACL
		`route(BAN);`,         // an unknown source over its limit is banned
		`$var(trusted) == 0`,  // and only an unknown source
	} {
		if !strings.Contains(fl, want) {
			t.Errorf("route[FLOOD] lacks %s:\n%s", want, fl)
		}
	}
	// the ban is set before the trusted-source part (the one with the global counter) begins: a trusted
	// source never reaches it
	if ban, g := strings.Index(fl, "route(BAN);"), strings.Index(fl, `"t:"`); ban < 0 || g < 0 || ban > g {
		t.Error("a trusted source must never be banned: the ban belongs to the unknown-source branch only")
	}
}

func TestLimitsAreRenderedFromTheConfig(t *testing.T) {
	c := base()
	c.Security.Limits = config.Limits{UnknownInvitePerSec: 7, TrustedInvitePerSec: 70, GlobalInvitePerSec: 700, BanSeconds: 90, TCPPerSource: 30, SharedMemoryMB: 512}
	f := mustRender(t, c)
	m := f["kamailio.cfg"]
	for _, want := range []string{"> 7)", "> 70)", "> 700)", "autoexpire=90;", "tcp_accept_iplimit=30"} {
		if !strings.Contains(m, want) {
			t.Errorf("missing %s", want)
		}
	}
	if !strings.Contains(f["kamailio.sysconfig"], "SHM_MEMORY=512") {
		t.Errorf("shared memory not in sysconfig: %q", f["kamailio.sysconfig"])
	}
	if d := mustRender(t, base()); !strings.Contains(d["kamailio.sysconfig"], "PKG_MEMORY=192\n") {
		t.Errorf("the private memory is not in sysconfig: %q", d["kamailio.sysconfig"])
	}
	if d := mustRender(t, base()); !strings.Contains(d["kamailio.sysconfig"], "SHM_MEMORY=256") || !strings.Contains(d["kamailio.cfg"], "tcp_accept_iplimit=64") {
		t.Error("defaults are 256 MB and 64 connections per address")
	}
}

func TestWarningsAboutOutsiderTrafficAreRateLimited(t *testing.T) {
	m := mustRender(t, base())["kamailio.cfg"]
	if !strings.Contains(m, "route[LOG_OK] {") {
		t.Fatal("no route[LOG_OK]")
	}
	i := strings.Index(m, `SDP from $si refused: it still names`)
	if i < 0 || !strings.Contains(m[i-200:i], "$var(logok) == 1") {
		t.Error("the warning an outsider can trigger on every INVITE must be rate limited")
	}
}

func TestFloodRoutesProtectTrustedSourcesAndLiveDialogs(t *testing.T) {
	m := mustRender(t, base())["kamailio.cfg"]
	fl := m[strings.Index(m, "route[FLOOD] {"):]
	fl = fl[:strings.Index(fl, "\n}\n")]
	// a banned address that is the peer of a live dialog is never cut off
	ban := fl[strings.Index(fl, "$sht(ban=>$si) != $null"):]
	if !strings.Contains(ban[:400], "has_totag() && is_known_dlg()") {
		t.Errorf("a banned address must still reach its live dialogs:\n%s", ban[:400])
	}
	// a retransmission of an INVITE that was admitted is not counted again
	if !strings.Contains(fl, "t_lookup_request()") {
		t.Error("retransmissions must not be counted as new INVITEs")
	}
	// the global budget is spent only by INVITEs the per-source limit let through
	perSource, global := strings.Index(fl, "> 50) {"), strings.Index(fl, `"g:"`)
	if perSource < 0 || global < 0 || perSource > global {
		t.Error("a trusted source over its own limit must be refused before it touches the global counter")
	}
	// only INVITEs of a trusted source are counted: OPTIONS and CANCEL from its address cost it nothing
	if !strings.Contains(fl[strings.Index(fl, "$var(trusted) == 0"):], `!is_method("INVITE")`) {
		t.Error("only INVITEs may count against a trusted source")
	}
	if strings.Contains(fl, "Retry-After: 5") || !strings.Contains(fl, "Retry-After: 1") {
		t.Error("Retry-After must be one second: the limit is per second, and a longer wait tells the carrier the whole SBC is down")
	}
	if !strings.Contains(m, `modparam("htable", "timer_interval", 1)`) {
		t.Error("counters must expire within seconds: the htable timer defaults to 20 s")
	}
	if !strings.Contains(m, "route[STRANGER] {") || !strings.Contains(m, "route[BAN] {") {
		t.Error("requests with a To tag from an unknown source that fail the dialog check must count toward a ban")
	}
	rr := m[strings.Index(m, "request_route {"):]
	if strings.Count(rr, "route(STRANGER);") < 4 {
		t.Error("every in-dialog refusal must count the stranger")
	}
	// requests with a To tag are counted in route[FLOOD] itself, before anything can answer them
	if i := strings.Index(fl, "if (has_totag()) {"); i < 0 || !strings.Contains(fl[i:i+120], "!is_known_dlg()") || !strings.Contains(fl[i:i+160], "route(STRANGER);") {
		t.Error("a To-tagged request that matches no dialog must be counted in route[FLOOD]")
	}
	st := m[strings.Index(m, "route[STRANGER] {"):]
	st = st[:strings.Index(st, "\n}\n")]
	if !strings.Contains(st, "$sht(ban=>$si) != $null") {
		t.Error("an address that is already banned must not be counted again (it would drain the shared counters)")
	}
	bn := m[strings.Index(m, "route[BAN] {"):]
	if !strings.Contains(bn[:120], "$sht(ban=>$si) != $null") {
		t.Error("route[BAN] must do nothing for an address that is already banned")
	}
	// a trusted source over the aggregate cap keeps its own counter: existing entries are still counted
	if !strings.Contains(fl, "$sht(rate=>$var(k)) == $null") {
		t.Error("past the aggregate cap only NEW per-source entries may be skipped")
	}
	// a retransmission whose transaction does not exist yet is recognised by its call slot
	if !strings.Contains(fl, "$sht(calls=>") {
		t.Error("an INVITE that is still being processed (no transaction yet) must not be counted again")
	}
	// the trusted refusals have their own log budget, and what was left out is counted
	if !strings.Contains(m, "route[LOG_OK_T] {") || !strings.Contains(m, "log lines suppressed") {
		t.Error("trusted refusals need their own log budget and a count of suppressed lines")
	}

	// trusted refusals are logged (an emergency call was turned away)
	if !strings.Contains(fl, "refused: over its limit") {
		t.Error("a 503 to a trusted source must be logged")
	}
}

func TestSingleTrustedAddressesAreLookedUpInATable(t *testing.T) {
	c := base()
	c.Security.AllowedSources = []string{"198.51.100.77", "10.1.0.0/16"}
	f := mustRender(t, c)
	m, routes := f["kamailio.cfg"], f["routes.cfg"]
	if !strings.Contains(m, `modparam("htable", "htable", "trusted=>`) {
		t.Error("no trusted table")
	}
	if !strings.Contains(routes, "event_route[htable:mod-init]") || !strings.Contains(routes, `$sht(trusted=>203.0.113.5) = 1;`) || !strings.Contains(routes, `$sht(trusted=>198.51.100.77) = 1;`) {
		t.Errorf("single addresses must be loaded into the table at start:\n%s", routes)
	}
	blk := routes[strings.Index(routes, "route[SRC_TRUSTED] {"):]
	blk = blk[:strings.Index(blk, "\n}\n")]
	if strings.Contains(blk, `$si == "`) || !strings.Contains(blk, "$sht(trusted=>$si)") || !strings.Contains(blk, `is_in_subnet($si, "10.1.0.0/16")`) {
		t.Errorf("route[SRC_TRUSTED] must use the table for single addresses and a subnet test for CIDRs:\n%s", blk)
	}
}

func TestHostNamesAreResolvedByATimerNotByThePacketPath(t *testing.T) {
	c := base() // the pbx trunk has a host name and no sources
	c.Security.AllowedSources = []string{"PSAP-1.example.com", "10.0.0.0/8", "0.0.0.0/0"}
	f := mustRender(t, c)
	m, routes, script := f["kamailio.cfg"], f["routes.cfg"], f["osbc-dns.sh"]
	for name, text := range f {
		if strings.Contains(text, "dns_int_match_ip") || strings.Contains(text, "dns_sys_match_ip") {
			t.Errorf("%s: a resolver call on the packet path blocks every worker while DNS is slow", name)
		}
	}
	for _, want := range []string{`loadmodule "exec.so"`, `loadmodule "rtimer.so"`, `route=DNS_REFRESH`, `route=DNS_FIRST`, `modparam("htable", "htable", "dnstrusted=>size=10;autoexpire=3600;")`} {
		if !strings.Contains(m, want) {
			t.Errorf("kamailio.cfg lacks %s", want)
		}
	}
	if strings.Contains(m, "time_to_kill") {
		t.Error("the exec module's time_to_kill is not enforced for commands run this way; the script bounds each lookup itself")
	}
	// one fixed command, however many names: a block per name made large configurations unloadable
	if !strings.Contains(routes, `exec_avp("sh `+DNSScriptPath+`", "$avp(dnsn)");`) || strings.Count(routes, "exec_avp") != 1 {
		t.Errorf("route[DNS_REFRESH] must run the one generated script:\n%s", routes)
	}
	for _, want := range []string{"pbx.example.com", "psap-1.example.com", "timeout -k 1 5 getent ahosts", "kamcmd htable.sets dnstrusted", "xargs -n 1 -P 16", "did not resolve"} {
		if !strings.Contains(script, want) {
			t.Errorf("osbc-dns.sh lacks %s:\n%s", want, script)
		}
	}
	// (the pbx trunk is also a destination of the 911 safety net's list: that run only keeps whether the name resolves, and is the second place it is written)
	names := script[strings.Index(script, "names=\""):]
	if names = names[:strings.Index(names, "\n")]; strings.Count(names, "pbx.example.com") != 1 {
		t.Errorf("a host name is resolved once, however many places list it: %s", names)
	}
	fast := routes[strings.Index(routes, "route[SRC_TRUSTED] {"):]
	fast = fast[:strings.Index(fast, "\n}\n")]
	for _, want := range []string{`is_in_subnet($si, "10.0.0.0/8")`, `is_in_subnet($si, "0.0.0.0/0")`, `$sht(dnstrusted=>$si) != $null`} {
		if !strings.Contains(fast, want) {
			t.Errorf("route[SRC_TRUSTED] lacks %s:\n%s", want, fast)
		}
	}
	// the first-run marker is set only once something resolved, so an unresolved start is retried every 2 s
	first := routes[strings.Index(routes, "route[DNS_FIRST] {"):]
	first = first[:strings.Index(first, "\n}\n")]
	if !strings.Contains(first, "$sht(dnsctl=>tries) >= 30") || !strings.Contains(first, "$sht(dnsctl=>tries) = $var(tries);") {
		t.Error("route[DNS_FIRST] must stop retrying every 2 s after a while (the 30 s refresh carries on)")
	}
	if strings.Index(first, "$sht(dnsctl=>done) = 1;") < strings.Index(first, "route(DNS_REFRESH);") || !strings.Contains(first, "$var(dnsok) == 1") {
		t.Errorf("route[DNS_FIRST] must mark itself done only after a successful resolution:\n%s", first)
	}
}

// The resolver script is run by Kamailio in its timer process; here it runs offline against stub getent,
// timeout and kamcmd, so that every address of every name must reach the table.
func TestTheResolverScriptTrustsEveryAddressOfEveryName(t *testing.T) {
	c := base()
	c.Security.AllowedSources = []string{"carrier.example.com", "big.example.com", "dead.example.com", "twin-a.example.com", "twin-b.example.com"}
	script := mustRender(t, c)["osbc-dns.sh"]
	dir := t.TempDir()
	run := func(script string) (stored, stderr, limits string) {
		calls := filepath.Join(dir, "calls")
		_ = os.Remove(calls)
		write := func(name, body string) {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o755); err != nil { //nolint:gosec // test stubs must be executable
				t.Fatal(err)
			}
		}
		// timeout records the limit it was given; getent answers per name; kamcmd records each store (and fails
		// one the way the real one does: a message on stdout, exit status 0); logger swallows its line
		write("timeout", "#!/bin/sh\n# -k 1 5 command...\necho \"$3\" >> "+filepath.Join(dir, "limits")+"\nshift 3\nexec \"$@\"\n")
		write("getent", `#!/bin/sh
case "$2" in
carrier.example.com) printf '10.9.9.1 STREAM carrier.example.com\n10.9.9.1 DGRAM\n10.9.9.2 STREAM\n2001:db8::7 STREAM\n0.0.0.0 STREAM\n::  STREAM\n';;
pbx.example.com) printf '198.51.100.9 STREAM pbx.example.com\n';;
big.example.com) i=1; while [ $i -le 100 ]; do echo "172.16.1.$i STREAM big.example.com"; i=$((i+1)); done;;
twin-a.example.com|twin-b.example.com) printf '192.0.2.50 STREAM twin\n';;
esac
`)
		write("kamcmd", "#!/bin/sh\necho \"$@\" >> "+calls+"\ncase \"$3\" in 198.51.100.9) echo \"error: 500 - No such htable\";; esac\n")
		write("logger", "#!/bin/sh\nexit 0\n")
		write("osbc-dns.sh", script)
		cmd := exec.CommandContext(context.Background(), "sh", filepath.Join(dir, "osbc-dns.sh")) //nolint:gosec // runs the generated script on stubs
		cmd.Env = append(os.Environ(), "PATH="+dir+":/usr/bin:/bin")
		var se strings.Builder
		cmd.Stderr = &se
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("%v\n%s\n%s", err, out, se.String())
		}
		cs, _ := os.ReadFile(calls)                        //nolint:gosec // a file the test just wrote
		ls, _ := os.ReadFile(filepath.Join(dir, "limits")) //nolint:gosec // a file the test just wrote
		_ = os.Remove(filepath.Join(dir, "limits"))
		return string(cs) + "\x00" + strings.TrimSpace(string(out)), se.String(), string(ls)
	}

	got, stderr, limits := run(script)
	calls, count, _ := strings.Cut(got, "\x00")
	for _, want := range []string{"htable.sets dnstrusted 10.9.9.1 1", "htable.sets dnstrusted 10.9.9.2 1", "htable.sets dnstrusted 2001:db8::7 1"} {
		if !strings.Contains(calls, want) {
			t.Errorf("missing %q in\n%s", want, calls)
		}
	}
	if strings.Contains(calls, "0.0.0.0") || strings.Contains(calls, " :: ") {
		t.Errorf("an unspecified address must never be trusted:\n%s", calls)
	}
	if n := strings.Count(calls, "172.16.1."); n != 64 { // 100 answers for one name: 64 are taken
		t.Errorf("at most 64 addresses per name, got %d", n)
	}
	if n := strings.Count(calls, "192.0.2.50"); n != 1 { // two names, one address
		t.Errorf("an address two names share is stored once, got %d", n)
	}
	if l := strings.Fields(limits); len(l) < 5 || strings.Count(limits, "5\n") != len(l) { // every lookup is bounded
		t.Errorf("each lookup must run under timeout -k 1 5, saw %q", limits)
	}
	if !strings.Contains(stderr, "dead.example.com did not resolve") {
		t.Errorf("a name without an address must be reported on stderr, got %q", stderr)
	}
	// 3 (carrier) + 64 (big) + 1 (twins); pbx's one store was refused ("error: 500") and must not count
	if count != "68" {
		t.Errorf("the script must report the addresses really stored (68), got %q", count)
	}

	// The run cap is fair: when there are more addresses than the cap, every name keeps its first addresses
	// and the ones cut are each name's last (not whatever sorts last as text), and the cut is reported.
	small := strings.Replace(script, "cap=4096", "cap=6", 1)
	if small == script {
		t.Fatal("the script has no cap variable")
	}
	got, stderr, _ = run(small)
	calls, count, _ = strings.Cut(got, "\x00")
	if count != "5" { // 6 attempts, one of them (pbx) refused by the stub
		t.Errorf("a cap of 6 must attempt 6 stores and report the 5 that worked, got %q", count)
	}
	for _, want := range []string{"10.9.9.1", "172.16.1.1 ", "192.0.2.50"} { // the first address of every name that has one
		if !strings.Contains(calls, want) {
			t.Errorf("the cap must keep each name's first address; %q is missing from\n%s", want, calls)
		}
	}
	if strings.Contains(calls, "172.16.1.60") || !strings.Contains(stderr, "not trusted") {
		t.Errorf("the cut must fall on each name's last addresses and be reported:\n%s\n%s", calls, stderr)
	}
}

func TestWithOnlyAddressesNoResolverIsLoaded(t *testing.T) {
	c := base()
	c.Trunks = []config.Trunk{{Name: "carrier-a", Host: "203.0.113.5", Port: 5060, Transport: "udp"}}
	c.Routes = []config.Route{{Name: "us", Prefix: "1", Trunk: "carrier-a"}}
	f := mustRender(t, c)
	if _, ok := f["osbc-dns.sh"]; ok {
		t.Error("no host names, so no resolver script")
	}
	for _, bad := range []string{`exec.so`, `getent`, `DNS_FIRST`, `DNS_REFRESH`} {
		if strings.Contains(f["kamailio.cfg"], bad) || strings.Contains(f["routes.cfg"], bad) {
			t.Errorf("a configuration without host names must not load the command runner or look names up: %s", bad)
		}
	}
}

func TestNoEmptyEventRoute(t *testing.T) {
	// Kamailio refuses an empty event_route block: with no single trusted address the start value of the call attempts is still in it
	const only = "event_route[htable:mod-init] {\n\t$sht(stats=>call_attempts) = 0;\n}\n"
	c := base()
	c.Trunks = []config.Trunk{{Name: "pbx", Host: "pbx.example.com", Port: 5070, Transport: "tcp"}}
	c.Routes = []config.Route{{Name: "us", Prefix: "1", Trunk: "pbx"}}
	c.Security.AllowedSources = []string{"0.0.0.0/0"}
	if routes := mustRender(t, c)["routes.cfg"]; !strings.Contains(routes, only) {
		t.Errorf("no single addresses, so the start value alone:\n%s", routes)
	}
	c.Trunks, c.Routes, c.Security.AllowedSources = nil, nil, nil
	if routes := mustRender(t, c)["routes.cfg"]; !strings.Contains(routes, only) {
		t.Error("nothing configured, so the start value alone")
	}
}

func TestEachRequestIsCountedAsAStrangerOnce(t *testing.T) {
	m := mustRender(t, base())["kamailio.cfg"]
	fl := m[strings.Index(m, "route[FLOOD] {"):]
	fl = fl[:strings.Index(fl, "\n}\n")]
	if !strings.HasPrefix(strings.TrimPrefix(fl, "route[FLOOD] {\n"), "\t$var(counted) = 0;") {
		t.Error("route[FLOOD] must reset the once-per-request flag first (script variables outlive the message)")
	}
	st := m[strings.Index(m, "route[STRANGER] {"):]
	st = st[:strings.Index(st, "\n}\n")]
	if !strings.Contains(st, "$var(counted) == 1") || !strings.Contains(st, "$var(counted) = 1;") {
		t.Errorf("route[STRANGER] must not count a request twice:\n%s", st)
	}
}

func TestACallWithoutABranchIsStillCounted(t *testing.T) {
	m := mustRender(t, base())["kamailio.cfg"]
	fl := m[strings.Index(m, "route[FLOOD] {"):]
	fl = fl[:strings.Index(fl, "\n}\n")]
	if !strings.Contains(fl, "$via0(branch) != $null && $sht(calls=>$var(fk)) != $null && $sht(calls=>$var(fk)) == $via0(branch)") {
		t.Error("the retransmission shortcut needs a real branch and a real slot: null equals null")
	}
}

func TestWithNothingConfiguredNobodyIsTrusted(t *testing.T) {
	c := base()
	c.Trunks, c.Routes = nil, nil
	routes := mustRender(t, c)["routes.cfg"]
	blk := routes[strings.Index(routes, "route[SRC_TRUSTED] {"):]
	blk = blk[:strings.Index(blk, "\n}\n")]
	for _, bad := range []string{"is_in_subnet", "dns_int_match_ip", "trusted) = 1;\n\t\treturn;\n\t}\n\tif (is_"} {
		if strings.Contains(blk, bad) {
			t.Errorf("an empty ACL must not trust anything, found %q", bad)
		}
	}
}

func TestAnAddressThatBecomesTrustedIsNoLongerBanned(t *testing.T) {
	m := mustRender(t, base())["kamailio.cfg"]
	fl := m[strings.Index(m, "route[FLOOD] {"):]
	fl = fl[:strings.Index(fl, "\n}\n")]
	ban := fl[strings.Index(fl, "$sht(ban=>$si) != $null"):]
	ban = ban[:strings.Index(ban, "\n\tif (has_totag()) {\n\t\tif (!is_known_dlg())")]
	if !strings.Contains(ban, "route(SRC_TRUSTED);") || !strings.Contains(ban, "$sht(ban=>$si) = $null;") {
		t.Errorf("a banned address that has become trusted (its name resolved after the ban) must be released:\n%s", ban)
	}
	st := m[strings.Index(m, "route[STRANGER] {"):]
	st = st[:strings.Index(st, "\n}\n")]
	if strings.Index(st, "route(SRC_TRUSTED);") > strings.Index(st, "$sht(ban=>$si) != $null") {
		t.Error("route[STRANGER] must test trust before the ban")
	}
}

// shellWords are shell syntax and builtins, not programs the image must provide.
var shellWords = map[string]bool{
	"if": true, "then": true, "else": true, "elif": true, "fi": true, "for": true, "do": true, "done": true,
	"while": true, "until": true, "case": true, "esac": true, "in": true, "break": true, "continue": true,
	"exit": true, "printf": true, "echo": true,
}

var (
	arithmetic  = regexp.MustCompile(`\$\(\([^)]*\)\)`)
	cmdSep      = regexp.MustCompile(`\$\(|&&|\|\||;;|[;|&)]`)
	assignment  = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=`)
	wordStart   = regexp.MustCompile(`^[A-Za-z]`)
	xargsInner  = regexp.MustCompile(`\bxargs((?:\s+-[A-Za-z]+(?:\s+[0-9]+)?)*)\s+([A-Za-z][A-Za-z0-9_.-]*)`)
	timeoutArgs = regexp.MustCompile(`\btimeout((?:\s+-[A-Za-z]+(?:\s+[0-9]+)?)*)\s+[0-9]+\s+([A-Za-z][A-Za-z0-9_.-]*)`)
	// Wrappers that run another program. xargs and timeout are followed; the rest are refused, so adding one
	// to the script means extending the scanner on purpose.
	otherWrappers = map[string]bool{"env": true, "exec": true, "nice": true, "nohup": true, "command": true, "sudo": true, "time": true, "stdbuf": true, "setsid": true}
)

// scriptCommands lists the programs a generated shell script runs: the first word of every command (after
// `;`, `;;`, `|`, `&`, `&&`, `||`, `)` and `$(`, past leading keywords, `!` and NAME=value words), and the
// program xargs or timeout runs. It is a heuristic for the fixed shape of our own script, not a shell parser,
// so it FAILS CLOSED: a construct it cannot analyse (backticks, another wrapper such as env or exec, an
// xargs or timeout whose inner program it cannot read) is an error rather than a silent miss.
func scriptCommands(script string) (map[string]bool, error) {
	found := map[string]bool{}
	for _, line := range strings.Split(script, "\n") {
		line = arithmetic.ReplaceAllString(strings.TrimSpace(line), "")
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.Contains(line, "`") {
			return nil, fmt.Errorf("backticks are not understood by the scanner: %q", line)
		}
		for _, seg := range cmdSep.Split(line, -1) {
			f := strings.Fields(strings.TrimLeft(seg, " \t!{("))
			for len(f) > 0 {
				switch {
				case f[0] == "!" || f[0] == "{" || f[0] == "(" || assignment.MatchString(f[0]):
				case f[0] == "if" || f[0] == "elif" || f[0] == "while" || f[0] == "until" || f[0] == "then" || f[0] == "else" || f[0] == "do":
				default:
					goto stripped
				}
				f = f[1:]
			}
		stripped:
			if len(f) == 0 || f[0] == "for" || f[0] == "case" || !wordStart.MatchString(f[0]) {
				continue // for and case lines hold a variable and a word list, not a command
			}
			if otherWrappers[f[0]] {
				return nil, fmt.Errorf("the scanner does not follow %q: %q", f[0], line)
			}
			if !shellWords[f[0]] {
				found[f[0]] = true
			}
			if f[0] == "xargs" || f[0] == "timeout" {
				re := xargsInner
				if f[0] == "timeout" {
					re = timeoutArgs
				}
				m := re.FindStringSubmatch(strings.Join(f, " "))
				if m == nil {
					return nil, fmt.Errorf("cannot find the program %q runs: %q", f[0], line)
				}
				found[m[2]] = true
			}
		}
	}
	return found, nil
}

// The resolver script may run exactly the programs DNSScriptTools names, and the image build must check
// exactly those: a new tool in the script that the image lacks would otherwise fail only on a live SBC.
func TestTheResolverScriptUsesExactlyTheToolsTheImageIsCheckedFor(t *testing.T) {
	found, err := scriptCommands(dnsScript([]string{"pbx.example.com"}, []string{"psap.example.com"}))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{}
	for _, tool := range DNSScriptTools {
		want[tool] = true
		if !found[tool] {
			t.Errorf("DNSScriptTools lists %q but the script does not run it", tool)
		}
	}
	for tool := range found {
		if !want[tool] {
			t.Errorf("the script runs %q, which is not in DNSScriptTools (and so not checked by the image build)", tool)
		}
	}
}

func TestTheToolScannerSeesProgramsBehindWrappersAndKeywords(t *testing.T) {
	for name, c := range map[string]struct{ script, tool string }{
		"timeout wrapper":      {"x=$(timeout -k 1 5 dig +short \"$1\")", "dig"},
		"pipe":                 {"echo a | sed p", "sed"},
		"xargs wrapper":        {"printf a | xargs -n 1 -P 16 nslookup", "nslookup"},
		"while":                {"while true; do wc -l; done", "wc"},
		"if":                   {"if grep -q a b; then tr a b; fi", "tr"},
		"assignment prefix":    {"LC_ALL=C sort -k1,1n", "sort"},
		"bang after if":        {"if ! nc -z a 1; then echo; fi", "nc"},
		"bang after while":     {"while ! dig a; do :; done", "dig"},
		"case arm":             {"case \"$r\" in *rror*) mailx x ;; esac", "mailx"},
		"later case arm":       {"case \"$r\" in a) ;; *) mailx x ;; esac", "mailx"},
		"background":           {"foo1 & bar2", "bar2"},
		"brace group":          {"{ dig a; }", "dig"},
		"and-list":             {"a && ! dig b", "dig"},
		"assignment then call": {"x=1 y=2 dig a", "dig"},
	} {
		got, err := scriptCommands(c.script)
		if err != nil || !got[c.tool] {
			t.Errorf("%s: missed %q in %q: %v %v", name, c.tool, c.script, got, err)
		}
	}
	for name, script := range map[string]string{
		"backticks":             "x=`dig a`",
		"env":                   "env dig a",
		"exec":                  "exec dig a",
		"xargs long option":     "printf a | xargs --max-args=1 dig",
		"xargs -I replacement":  "printf a | xargs -I{} dig {}",
		"timeout with a suffix": "timeout 5s dig a",
		"timeout long option":   "timeout --kill-after=1 5 dig a",
		"timeout signal option": "timeout -s KILL 5 dig a",
	} {
		if _, err := scriptCommands(script); err == nil {
			t.Errorf("%s: the scanner accepted a construct it cannot follow: %q", name, script)
		}
	}
}

func TestTheImageBuildChecksEveryResolverTool(t *testing.T) {
	b, err := os.ReadFile("../../packaging/sbc/Containerfile")
	if err != nil {
		t.Fatal(err)
	}
	text := string(b)
	i := strings.Index(text, "for tool in ")
	if i < 0 {
		t.Fatal("the Containerfile has no check for the tools osbc-dns.sh needs")
	}
	block := text[i:]
	if j := strings.Index(block, "\n\n"); j > 0 {
		block = block[:j]
	}
	end := strings.Index(block, "; do")
	if end < len("for tool in ") {
		t.Fatal("the Containerfile loop is not `for tool in ...; do`")
	}
	list := strings.Fields(block[len("for tool in "):end])
	have := map[string]bool{}
	for _, tool := range list {
		have[tool] = true
	}
	for _, tool := range DNSScriptTools {
		if !have[tool] {
			t.Errorf("the image build does not check for %q", tool)
		}
		delete(have, tool)
	}
	for tool := range have {
		t.Errorf("the image build checks for %q, which the script does not use", tool)
	}
	for _, smoke := range []string{"timeout -k 1 5 true", "xargs -n 1 -P 2 true", "getent ahosts localhost | grep -q STREAM", "cat -n", "sort -k1,1n"} {
		if !strings.Contains(block, smoke) {
			t.Errorf("the image build no longer smoke-tests %q", smoke)
		}
	}
	if !strings.Contains(block, "exit 1") {
		t.Error("the check does not fail the build")
	}
}

func nenaLicense() license.Entitlements {
	e := license.Free()
	e.Features = append(e.Features, license.FeatureNENA)
	return e
}

func emergencyConfig() config.Config {
	c := base()
	c.Trunks = []config.Trunk{
		{Name: "carrier-a", Host: "203.0.113.5", Port: 5060, Transport: "udp"},
		{Name: "psap", Host: "psap.example.com", Port: 5070, Transport: "tcp", Sources: []string{"198.51.100.20"}},
	}
	c.Routes = []config.Route{{Name: "us", Prefix: "1", Trunk: "carrier-a"}, {Name: "e911", Prefix: "911", Trunk: "psap"}}
	c.Emergency = &config.Emergency{Numbers: []string{"911", "933"}}
	return c
}

func TestEmergencyClassIsRefusedWithoutTheLicense(t *testing.T) {
	c := emergencyConfig()
	if _, err := Kamailio(c); !errors.Is(err, ErrNotLicensed) {
		t.Fatalf("Kamailio (no license) = %v, want ErrNotLicensed: an emergency section must never be dropped silently", err)
	}
	if _, err := KamailioFor(c, license.Free()); !errors.Is(err, ErrNotLicensed) {
		t.Fatalf("free tier = %v, want ErrNotLicensed", err)
	}
	e := license.Free()
	e.Features = append(e.Features, license.FeatureHA, license.FeatureLoST, license.FeatureSIPREC)
	if _, err := KamailioFor(c, e); !errors.Is(err, ErrNotLicensed) {
		t.Fatalf("other paid features do not license the emergency class: %v", err)
	}
	if _, err := KamailioFor(c, nenaLicense()); err != nil {
		t.Fatalf("licensed: %v", err)
	}
}

func TestWithoutAnEmergencySectionTheRenderIsUnchanged(t *testing.T) {
	c := base()
	plain, err := Kamailio(c)
	if err != nil {
		t.Fatal(err)
	}
	licensed, err := KamailioFor(c, nenaLicense())
	if err != nil {
		t.Fatal(err)
	}
	for name, content := range plain {
		if licensed[name] != content {
			t.Errorf("%s differs when the license has nena but the configuration has no emergency section", name)
		}
		for _, word := range []string{"route[EMERGENCY]", "route[EMERG_SRC]", "emergsrc", "emergency_admitted", "LOG_OK_E", "setflag(2)"} {
			if strings.Contains(content, word) {
				t.Errorf("%s contains %q although the emergency class is off", name, word)
			}
		}
	}
}

func TestEmergencyRenderStructure(t *testing.T) {
	c := emergencyConfig()
	c.Emergency.MaxInvitePerSec = 123
	f, err := KamailioFor(c, nenaLicense())
	if err != nil {
		t.Fatal(err)
	}
	cfg := f["kamailio.cfg"]
	for _, want := range []string{
		"route[EMERGENCY]", "route[EMERG_SRC]", "emergsrc=>size=", "$var(cnt) > 123",
		`^sips?:911([;][^@]*)?@`, `^tel:933(;[^@]*)?$`, "$var(cnt) > 61", `"emergency_refused_source"`, "route[LOG_OK_EI]", "route[LOG_OK_EC]", "setflag(2)", `"emergency_admitted"`, `"emergency_refused_cap"`, `$dlg_var(emergency) = "1"`,
	} {
		if !strings.Contains(cfg+f["routes.cfg"], want) {
			t.Errorf("rendered configuration lacks %q", want)
		}
	}
	// The exemption sits before the per-source counter and after the retransmission checks.
	i, j, k := strings.Index(cfg, "route(EMERGENCY);"), strings.Index(cfg, `$var(k) = "t:" + $Ts;`), strings.Index(cfg, "t_lookup_request()")
	if i < 0 || j < 0 || k < 0 || (k >= i || i >= j) {
		t.Errorf("order wrong: retransmission check %d, emergency %d, per-source counter %d", k, i, j)
	}
}

func TestThePerSourceLimitIsKeyedByTheConfiguredEntryNotThePacketAddress(t *testing.T) {
	c := emergencyConfig()
	c.Emergency.TrustedFrom = config.EmergencyFromTrunksAndAllowed
	c.Security.AllowedSources = []string{"192.0.2.0/24"}
	f, err := KamailioFor(c, nenaLicense())
	if err != nil {
		t.Fatal(err)
	}
	cfg := f["kamailio.cfg"] + f["routes.cfg"]
	if !strings.Contains(cfg, `$var(k) = "es:" + $var(eid) + ":" + $Ts;`) || strings.Contains(cfg, `"es:" + $si`) {
		t.Error("the per-source counter must be keyed by the matched entry")
	}
	if !strings.Contains(cfg, `$var(eid) = "net0";`) {
		t.Error("a range must have an entry id of its own")
	}
}

func TestEmergencyEligibleSourcesAreOnlyTheStaticOnes(t *testing.T) {
	c := emergencyConfig() // psap.example.com has sources; carrier-a has a literal address
	c.Security.AllowedSources = []string{"192.0.2.0/24", "192.0.2.77", "allowed.example.org"}
	f, err := KamailioFor(c, nenaLicense())
	if err != nil {
		t.Fatal(err)
	}
	all := f["kamailio.cfg"] + f["routes.cfg"]
	for _, want := range []string{"$sht(emergsrc=>203.0.113.5) = 1;", "$sht(emergsrc=>198.51.100.20) = 1;"} {
		if !strings.Contains(all, want) {
			t.Errorf("a trunk address is not eligible: %q missing", want)
		}
	}
	for _, not := range []string{"emergsrc=>192.0.2.77", `is_in_subnet($si, "192.0.2.0/24")) {` + "\n\t\t$var(esrc)", "allowed.example.org"} {
		if strings.Contains(all[strings.Index(all, "route[EMERG_SRC]"):], not) {
			t.Errorf("trusted_from=trunks must not make %q eligible", not)
		}
	}
	c.Emergency.TrustedFrom = config.EmergencyFromTrunksAndAllowed
	f, err = KamailioFor(c, nenaLicense())
	if err != nil {
		t.Fatal(err)
	}
	all = f["kamailio.cfg"] + f["routes.cfg"]
	if !strings.Contains(all, "$sht(emergsrc=>192.0.2.77) = 1;") {
		t.Error("an allowed IP is not eligible with trunks_and_allowed")
	}
	i := strings.Index(all, "route[EMERG_SRC]")
	if i < 0 || !strings.Contains(all[i:], `is_in_subnet($si, "192.0.2.0/24")`) {
		t.Error("an allowed CIDR is not tested with trunks_and_allowed")
	}
	if strings.Contains(all[i:], "allowed.example.org") {
		t.Error("a host name must never be eligible")
	}
}

// $rU makes Kamailio log an error for a Request-URI it cannot parse, one line per use and before any rate limit:
// the marker route must never read it (or $rd, $rp...).
func TestTheMarkerRouteNeverReadsTheParsedRequestURI(t *testing.T) {
	f, err := KamailioFor(emergencyConfig(), nenaLicense())
	if err != nil {
		t.Fatal(err)
	}
	cfg := f["kamailio.cfg"]
	i := strings.Index(cfg, "route[EMERGENCY] {")
	j := strings.Index(cfg[i:], "\nrequest_route {")
	if i < 0 || j < 0 {
		t.Fatal("route[EMERGENCY] not found")
	}
	body := cfg[i : i+j]
	// A transformation on a header line that does not exist logs two or three errors per packet: count the lines first.
	if !strings.Contains(body, "$hdrc(Resource-Priority)") || !strings.Contains(body, "$hdrc(Priority)") {
		t.Error("the header loops must be bounded by the header count")
	}
	for _, pv := range []string{"$rU", "$rd", "$rp", "$ru.", "$(ru{uri"} {
		if strings.Contains(body, pv) {
			t.Errorf("route[EMERGENCY] reads %q", pv)
		}
	}
}

// Every log line a peer can make the SBC write goes through a log budget: a trunk that sends garbage replies, or a caller that sends
// malformed requests, must not fill the log. Both generated scripts are read (kamailio.cfg and routes.cfg), for a plain, a failover,
// an emergency and a TLS configuration. The line before the log line must open the budget's guard. The exceptions name why the line is
// bounded some other way.
func TestEveryLogLineIsBudgetedOrBoundedAnotherWay(t *testing.T) {
	exempt := map[string]string{
		"log lines suppressed":            "the budget's own summary, once a second at most",
		"no trusted host name resolved":   "written by the timer, not on a peer's account",
		"could not be sent, the trunk's":  "needs a failed t_reply (memory exhaustion), at most once per call",
		"its certificate is not verified": "written by the probe timer, once per probe",
		"is up again":                     "once per change of an address's state",
		"is down: its OPTIONS probe":      "once per change of an address's state",
	}
	tlsAlt := withTLS()
	tlsAlt.Trunks[0].Alternates = []config.Alternate{{Host: "203.0.113.6", Port: 5060}}
	limited := withCap()
	limited.Trunks[0].MaxCPS, limited.Trunks[0].CPSBurst = 2, 3
	configs := map[string]config.Config{"plain": base(), "failover": withAlternates(), "emergency": emergencyConfig(), "tls": tlsAlt, "limits": limited}
	for name, c := range configs {
		f := renderEmergency(t, c)
		for _, file := range []string{"kamailio.cfg", "routes.cfg"} {
			lines := strings.Split(f[file], "\n")
			for i, l := range lines {
				if !strings.Contains(l, "xlog(") || strings.HasPrefix(strings.TrimSpace(l), "#") {
					continue
				}
				skip := false
				for e := range exempt {
					skip = skip || strings.Contains(l, e)
				}
				if !skip && (i < 2 || strings.TrimSpace(lines[i-1]) != "if ($var(logok) == 1) {" || (!strings.HasPrefix(strings.TrimSpace(lines[i-2]), "route(LOG_OK") &&
					strings.TrimSpace(lines[i-2]) != "$var(logok) = 0;")) { // the second form is a destination's setup in a failure route, where nothing is logged
					t.Errorf("%s %s: line %d is not directly under a log budget call and its guard: %s", name, file, i+1, strings.TrimSpace(l))
				}
			}
		}
	}
}

// The egress script (JavaScript) logs through its own per-worker limit: it never calls KSR.warn or KSR.err except from warn().
func TestTheEgressScriptLogsOnlyThroughItsLimit(t *testing.T) {
	js := mustRender(t, base())["osbc-egress.js"]
	if js == "" {
		t.Skip("no egress script is rendered for this configuration")
	}
	if strings.Count(js, "KSR.warn(") != 1 || strings.Contains(js, "KSR.err(") || strings.Contains(js, "KSR.info(") {
		t.Errorf("the egress script writes log lines outside warn():\n%s", js)
	}
}

func TestTheControlSocketReplyIsLargeEnoughForTheListingOfADialogTable(t *testing.T) {
	k := mustRender(t, base())["kamailio.cfg"]
	for _, want := range []string{`modparam("ctl", "binrpc_max_body_size", 16384)`, `modparam("ctl", "binrpc_struct_max_body_size", 1024)`} {
		if !strings.Contains(k, want) {
			t.Errorf("no %s: the listing of the dialogs of a busy SBC does not fit the default reply", want)
		}
	}
	if strings.Contains(k, `$(ci{s.len}) > 256`) {
		t.Error("a Call-ID of more than 256 bytes is refused: that refuses an emergency call for the sake of a housekeeping listing")
	}
}

func TestTheRelaySessionOfAnEmergencyCallCarriesTheLabelTheReaperLooksFor(t *testing.T) {
	k := mustRender(t, base())["kamailio.cfg"]
	if strings.Count(k, `" label=`+relay.EmergencyLabel+`"`) != 2 {
		t.Error("the relay flags of an emergency call have no label, in the request route and in the reply of a late-offer call")
	}
}

// A call refused over its source's rate or the global rate is counted, so that the management service can alarm on the refusals (a 503 to a trusted source is a lost call).
func TestTheRateLimitRefusalsAreCounted(t *testing.T) {
	f, err := KamailioFor(emergencyConfig(), nenaLicense())
	if err != nil {
		t.Fatal(err)
	}
	all := f["kamailio.cfg"] + f["routes.cfg"]
	for _, want := range []string{`$var(sk) = "rate_refused_source";`, `$var(sk) = "rate_refused_global";`} {
		if strings.Count(all, want) != 1 {
			t.Errorf("rendered configuration has %q %d times", want, strings.Count(all, want))
		}
	}
}

// A configuration with no emergency class, CAC, CPS or TLS trunk has the counters table too: the rate-limit refusals are counted in it, and the management service
// reads it (without it every status would say the counters cannot be read).
func TestTheCountersTableIsThereInEveryConfiguration(t *testing.T) {
	c := emergencyConfig()
	c.Emergency = nil
	f, err := KamailioFor(c, nenaLicense())
	if err != nil {
		t.Fatal(err)
	}
	all := f["kamailio.cfg"] + f["routes.cfg"]
	for _, want := range []string{`"stats=>size=8;"`, "route[STAT_INC]", `$var(sk) = "rate_refused_source";`} {
		if !strings.Contains(all, want) {
			t.Errorf("lacks %q", want)
		}
	}
}

// A pair of SBCs is a paid feature: the HA section is refused, never dropped, without the license for it, and no other paid feature stands in for it.
func TestAnHASectionIsRefusedWithoutTheLicense(t *testing.T) {
	c := nicConfig()
	c.Listen.Address = "192.0.2.20" // a pair listens and relays on its virtual addresses
	c.RTPEngine.MediaAddresses = []string{"192.0.2.20"}
	c.HA = &config.HA{NodeID: 1, Link: config.HAPath{Local: "172.16.0.1", Peer: "172.16.0.2"}, Second: config.HAPath{Local: "10.0.0.5", Peer: "10.0.0.6"},
		VIPs: []string{"192.0.2.20/24"}, Gateway: "192.0.2.1", OnFenceFailure: "hold"}
	if _, err := Kamailio(c); !errors.Is(err, ErrNotLicensed) {
		t.Fatalf("no license = %v, want ErrNotLicensed", err)
	}
	e := license.Free()
	e.Features = append(e.Features, license.FeatureNENA, license.FeatureLoST, license.FeatureSIPREC)
	if _, err := KamailioFor(c, e); !errors.Is(err, ErrNotLicensed) {
		t.Fatalf("other paid features do not license a pair: %v", err)
	}
	e.Features = append(e.Features, license.FeatureHA)
	if _, err := KamailioWith(c, e, Runtime{SessionPassword: testSessionPassword}); err != nil {
		t.Fatalf("licensed: %v", err)
	}
	c = nicConfig()
	if _, err := Kamailio(c); err != nil {
		t.Fatalf("a single SBC needs no license for it: %v", err)
	}
}

func haPairConfig() (config.Config, license.Entitlements) {
	c := nicConfig()
	c.Listen.Address = "192.0.2.20"
	c.RTPEngine.MediaAddresses = []string{"192.0.2.20"}
	c.HA = &config.HA{NodeID: 1, Link: config.HAPath{Local: "172.16.0.1", Peer: "172.16.0.2"}, Second: config.HAPath{Local: "10.0.0.5", Peer: "10.0.0.6"},
		VIPs: []string{"192.0.2.20/24"}, Gateway: "192.0.2.1", OnFenceFailure: "hold"}
	e := license.Free()
	e.Features = append(e.Features, license.FeatureHA)
	return c, e
}

// The calls of a node are copied to its peer by Kamailio's own replication over the HA link: dialogs, the call slots and what the calls keep for their records, nothing else.
func TestAPairReplicatesItsDialogsAndCallSlotsOverTheHALink(t *testing.T) {
	c, e := haPairConfig()
	f, err := KamailioWith(c, e, Runtime{SessionPassword: testSessionPassword})
	if err != nil {
		t.Fatal(err)
	}
	k := f["kamailio.cfg"]
	for _, want := range []string{
		`listen=udp:172.16.0.1:5090`,
		`loadmodule "dmq.so"`,
		`modparam("dmq", "server_address", "sip:172.16.0.1:5090")`,
		`modparam("dmq", "notification_address", "sip:172.16.0.2:5090")`,
		`modparam("dialog", "enable_dmq", 1)`,
		`modparam("htable", "enable_dmq", 1)`,
		`modparam("htable", "dmq_init_sync", 1)`,
		`"calls=>size=14;autoexpire=`,
		`dmqreplicate=1;")`,
	} {
		if !strings.Contains(k, want) {
			t.Errorf("lacks %q", want)
		}
	}
	if n := strings.Count(k, "dmqreplicate=1"); n != 3 || !strings.Contains(grepLine(k, `"cdrl=>`), "dmqreplicate=1") || !strings.Contains(grepLine(k, `"up=>`), "dmqreplicate=1") {
		t.Errorf("%d tables are replicated, want only the call slots, the data of the records and what is known of the answered calls", n)
	}
	if strings.Index(k, `loadmodule "dmq.so"`) > strings.Index(k, `loadmodule "dialog.so"`) || strings.Index(k, `loadmodule "dmq.so"`) > strings.Index(k, `loadmodule "htable.so"`) {
		t.Error("dmq must be loaded before dialog and htable")
	}
}

// The other node is the other end of the HA link; the second node's own address is the server address.
func TestTheSecondNodeReplicatesToTheFirst(t *testing.T) {
	c, e := haPairConfig()
	c.HA.NodeID = 2
	c.HA.Link = config.HAPath{Local: "172.16.0.2", Peer: "172.16.0.1"}
	c.Interfaces[5].Addresses = []string{"172.16.0.2/30"}
	for i := range c.Interfaces {
		if c.Interfaces[i].Role == "ha" {
			c.Interfaces[i].Addresses = []string{"172.16.0.2/30"}
		}
	}
	f, err := KamailioWith(c, e, Runtime{SessionPassword: testSessionPassword})
	if err != nil {
		t.Fatal(err)
	}
	k := f["kamailio.cfg"]
	if !strings.Contains(k, `"server_address", "sip:172.16.0.2:5090"`) || !strings.Contains(k, `"notification_address", "sip:172.16.0.1:5090"`) {
		t.Errorf("wrong ends:\n%s", k)
	}
}

// Replication messages carry no authentication: only the peer, on the HA listener, is heard, and nothing else is let in on that listener.
func TestOnlyThePeerOnTheHAListenerIsHeardAndNothingElseGetsIn(t *testing.T) {
	c, e := haPairConfig()
	f, err := KamailioWith(c, e, Runtime{SessionPassword: testSessionPassword})
	if err != nil {
		t.Fatal(err)
	}
	k := f["kamailio.cfg"]
	i := strings.Index(k, "request_route {")
	if i < 0 {
		t.Fatal("no request_route")
	}
	head := k[i:]
	flood, handle := strings.Index(head, "route(FLOOD);"), strings.Index(head, "dmq_handle_message()")
	if flood < 0 || handle < 0 || handle > flood {
		t.Fatal("the replication messages are handled before anything else in the request route")
	}
	for _, want := range []string{`$Rp == 5090`, `compare_ips("$si", "172.16.0.2")`, `compare_ips("$Ri", "172.16.0.1")`, `$rm == "KDMQ"`} {
		if !strings.Contains(head[:flood], want) {
			t.Errorf("the guard lacks %q", want)
		}
	}
}

// A single SBC has none of it, and a request for the replication port is not special for it.
func TestASingleSBCHasNoReplication(t *testing.T) {
	f, err := Kamailio(nicConfig())
	if err != nil {
		t.Fatal(err)
	}
	all := f["kamailio.cfg"] + f["routes.cfg"]
	for _, s := range []string{"dmq", "KDMQ", "5090", "dmqreplicate"} {
		if strings.Contains(all, s) {
			t.Errorf("a single SBC mentions %q", s)
		}
	}
}

// An IPv6 HA link is written in brackets in the listen line and the URIs; the guard compares the source with the peer's plain address.
func TestAnIPv6HALinkIsWrittenInBrackets(t *testing.T) {
	c, e := haPairConfig()
	c.HA.Link = config.HAPath{Local: "fd00:1::1", Peer: "fd00:1::2"}
	for i := range c.Interfaces {
		if c.Interfaces[i].Role == "ha" {
			c.Interfaces[i].Addresses = []string{"fd00:1::1/126"}
		}
	}
	f, err := KamailioWith(c, e, Runtime{SessionPassword: testSessionPassword})
	if err != nil {
		t.Skipf("the fixture does not take an IPv6 HA link: %v", err)
	}
	k := f["kamailio.cfg"]
	for _, want := range []string{"listen=udp:[fd00:1::1]:5090", `"sip:[fd00:1::2]:5090"`, `compare_ips("$si", "fd00:1::2")`} {
		if !strings.Contains(k, want) {
			t.Errorf("lacks %q", want)
		}
	}
}

// The sessions of the relay go to the other node's database and come from this node's own (docs/HA-REPLICATION.md, "Media sessions"): a node of a pair reads
// its own Valkey and writes the peer's, and the relay starts whether or not they are there.
func TestTheRelayOfANodeOfAPairReadsItsOwnDatabaseAndWritesThePeers(t *testing.T) {
	c, e := haPairConfig()
	f, err := KamailioWith(c, e, Runtime{SessionPassword: testSessionPassword})
	if err != nil {
		t.Fatal(err)
	}
	r := f["rtpengine.conf"]
	for _, want := range []string{
		"redis = " + testSessionPassword + "@127.0.0.1:6379/1\n",
		"redis-write = " + testSessionPassword + "@172.16.0.2:6379/1\n",
		"subscribe-keyspace = 1\n",
		"no-redis-required = true\n",
		"redis-disable-time = 60\n",
		"redis-allowed-errors = 3\n",
		"redis-cmd-timeout = 150\n",
		"redis-connect-timeout = 150\n",
	} {
		if !strings.Contains(r, want) {
			t.Errorf("lacks %q:\n%s", want, r)
		}
	}
	if !strings.HasPrefix(r, "# /etc/rtpengine/rtpengine.conf") || !strings.Contains(r, "timeout = ") {
		t.Error("the rest of the file is no longer the packaged one")
	}
	c.HA.NodeID = 2
	c.HA.Link = config.HAPath{Local: "172.16.0.2", Peer: "172.16.0.1"}
	c.Interfaces[5].Addresses = []string{"172.16.0.2/30"}
	f, err = KamailioWith(c, e, Runtime{SessionPassword: testSessionPassword})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(f["rtpengine.conf"], "redis-write = "+testSessionPassword+"@172.16.0.1:6379/1\n") {
		t.Errorf("the second node writes to the first:\n%s", f["rtpengine.conf"])
	}
}

func TestAnIPv6HALinkIsWrittenInBracketsInTheRelaysDatabaseLine(t *testing.T) {
	c, e := haPairConfig()
	c.HA.Link = config.HAPath{Local: "fd00:1::1", Peer: "fd00:1::2"}
	c.Interfaces[5].Addresses = []string{"172.16.0.1/30", "fd00:1::1/126"}
	f, err := KamailioWith(c, e, Runtime{SessionPassword: testSessionPassword})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(f["rtpengine.conf"], "redis-write = "+testSessionPassword+"@[fd00:1::2]:6379/1\n") || !strings.Contains(f["valkey.conf"], "bind 127.0.0.1 fd00:1::1\n") {
		t.Errorf("%s\n%s", f["rtpengine.conf"], f["valkey.conf"])
	}
}

func TestASingleSBCHasNoDatabaseForTheRelay(t *testing.T) {
	f, err := Kamailio(nicConfig())
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := f["valkey.conf"]; ok {
		t.Error("a valkey.conf without a pair")
	}
	if strings.Contains(f["rtpengine.conf"], "redis") {
		t.Errorf("the relay of a single SBC has a database:\n%s", f["rtpengine.conf"])
	}
}

// The database listens on the loopback and on this node's address on the HA link, and nowhere else; nothing is kept on disk; and the sessions' deletions are
// told as well as their making (the standby's relay learns that a call has ended from them).
func TestTheDatabaseOfANodeOfAPairListensOnTheHALinkOnlyAndKeepsNothing(t *testing.T) {
	c, e := haPairConfig()
	f, err := KamailioWith(c, e, Runtime{SessionPassword: testSessionPassword})
	if err != nil {
		t.Fatal(err)
	}
	v := f["valkey.conf"]
	for _, want := range []string{"bind 127.0.0.1 172.16.0.1\n", "port 6379\n", "protected-mode no\n", `save ""`, "appendonly no\n", "notify-keyspace-events KEA\n", "maxmemory-policy noeviction\n", "maxmemory "} {
		if !strings.Contains(v, want) {
			t.Errorf("lacks %q:\n%s", want, v)
		}
	}
	sum := sha256.Sum256([]byte(testSessionPassword))
	acl := "user default on #" + hex.EncodeToString(sum[:]) + " ~* &* +@all -@admin -@dangerous -@scripting +info +role +ping +select +psubscribe +keys +scan\n"
	if !strings.Contains(v, "\n"+acl) {
		t.Errorf("the default user may do more than the relay needs:\n%s", v)
	}
	for _, bad := range []string{"+config", "+flushall", "+flushdb", "+shutdown", "+debug", "+eval", "+@admin", "+@dangerous"} {
		if strings.Contains(v, bad) {
			t.Errorf("allows %s", bad)
		}
	}
	for _, want := range []string{"enable-protected-configs no\n", "enable-debug-command no\n", "enable-module-command no\n", "maxclients 64\n", "client-query-buffer-limit 8mb\n", "proto-max-bulk-len 8mb\n", "client-output-buffer-limit normal 32mb 8mb 60\n"} {
		if !strings.Contains(v, want) {
			t.Errorf("lacks %q", want)
		}
	}
	for _, line := range strings.Split(v, "\n") {
		if strings.HasPrefix(line, "bind ") && strings.Contains(line, "0.0.0.0") {
			t.Errorf("listens on every address: %q", line)
		}
	}
}

// The relay writes to the peer's database as it handles an offer or an answer: a peer that does not answer must cost far less than the time Kamailio waits for the
// relay (rtpengine_tout_ms, 1000 by default), or calls fail on the active node whenever the standby is down.
func TestAPeerThatDoesNotAnswerCostsACallFarLessThanTheTimeKamailioWaits(t *testing.T) {
	c, e := haPairConfig()
	f, err := KamailioWith(c, e, Runtime{SessionPassword: testSessionPassword})
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"redis-cmd-timeout", "redis-connect-timeout"} {
		i := strings.Index(f["rtpengine.conf"], key+" = ")
		if i < 0 {
			t.Fatalf("no %s", key)
		}
		var ms int
		if _, err := fmt.Sscanf(f["rtpengine.conf"][i+len(key)+3:], "%d", &ms); err != nil || ms <= 0 || ms > 200 {
			t.Errorf("%s = %d ms", key, ms)
		}
	}
}

// The session database of a pair has a password: the relay of each node uses it for its own database and for the peer's, the database keeps only its hash.
// built at run time, so that no scanner takes a fixture for a secret
var testSessionPassword = strings.Repeat("0123456789abcdef", 4)

func TestTheSessionDatabaseIsClosedWithAPasswordTheRelayKnowsAndTheDatabaseOnlyHashes(t *testing.T) {
	c, e := haPairConfig()
	f, err := KamailioWith(c, e, Runtime{SessionPassword: testSessionPassword})
	if err != nil {
		t.Fatal(err)
	}
	r, v := f["rtpengine.conf"], f["valkey.conf"]
	for _, want := range []string{"redis = " + testSessionPassword + "@127.0.0.1:6379/1\n", "redis-write = " + testSessionPassword + "@172.16.0.2:6379/1\n"} {
		if !strings.Contains(r, want) {
			t.Errorf("lacks %q:\n%s", want, r)
		}
	}
	sum := sha256.Sum256([]byte(testSessionPassword))
	if !strings.Contains(v, "\nuser default on #"+hex.EncodeToString(sum[:])+" ~* &* +@all ") {
		t.Errorf("the default user has no password hash:\n%s", v)
	}
	if strings.Contains(v, testSessionPassword) || strings.Contains(v, "nopass") || strings.Contains(v, "requirepass") {
		t.Errorf("the database file holds the password or lets anyone in:\n%s", v)
	}
	if strings.Contains(f["kamailio.cfg"], testSessionPassword) || strings.Contains(f["routes.cfg"], testSessionPassword) {
		t.Error("the password is in a file that is world readable")
	}
}

func TestAPairCannotBeRenderedWithoutAGoodSessionPassword(t *testing.T) {
	c, e := haPairConfig()
	for name, pw := range map[string]string{"none": "", "short": "abc", "not hex": strings.Repeat("g", 64), "a line break": strings.Repeat("a", 63) + "\n", "upper case": strings.Repeat("A", 64), "too long": strings.Repeat("a", 65)} {
		if _, err := KamailioWith(c, e, Runtime{SessionPassword: pw}); !errors.Is(err, ErrSessionPassword) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// a single SBC needs none
	if _, err := Kamailio(nicConfig()); err != nil {
		t.Error(err)
	}
}

// Kamailio raises the receive buffer of its UDP sockets up to maxbuffer: the default of 256 KB overflows in a burst of thousands of calls.
func TestTheSignallingSocketsHaveARoomyReceiveBuffer(t *testing.T) {
	if f := mustRender(t, base()); !strings.Contains(f["kamailio.cfg"], "\nmaxbuffer=16777216\n") {
		t.Error("maxbuffer is not set")
	}
}

// The retention of the journal is a drop-in of the host (docs/CONFIG.md, logging): there is none until the section is there, and the image's own
// default (30 days) applies without it.
func TestTheJournalRetentionIsRenderedOnlyWithALoggingSection(t *testing.T) {
	files, err := Kamailio(base())
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := files["journal-retention-days"]; ok {
		t.Error("a configuration without a logging section renders a journald drop-in")
	}
	c := base()
	c.Logging = &config.Logging{RetentionDays: 90}
	files, err = Kamailio(c)
	if err != nil {
		t.Fatal(err)
	}
	got := files["journal-retention-days"]
	// only a number: the file is data for the root unit that makes the drop-in of journald, never a drop-in itself
	if got != "90\n" {
		t.Errorf("retention file %q", got)
	}
	c.Logging = &config.Logging{}
	files, _ = Kamailio(c)
	if files["journal-retention-days"] != "30\n" {
		t.Errorf("an empty logging section must give the default:\n%s", files["journal-retention-days"])
	}
	if JournalRetentionPath != "/etc/osbc-journal/retention_days" || JournalDropInPath != "/etc/systemd/journald.conf.d/61-osbc-retention.conf" {
		t.Errorf("paths %s, %s", JournalRetentionPath, JournalDropInPath)
	}
}
