// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"errors"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

func captureRenderConfig() config.Config {
	c := base()
	c.Listen.TLSPort = 5061
	c.Listen.TLSContext = "cap"
	c.TLSContexts = []config.TLSContext{{Name: "cap", CAFile: "/etc/osbc/tls/cap-ca.pem", CertificateFile: "/etc/osbc/tls/cap.crt", PrivateKeyFile: "/etc/osbc/tls/cap.key"}}
	c.Capture = &config.Capture{Feeds: []config.CaptureFeed{{Name: "ops", Type: config.CaptureTypeHEP, Address: "capture.example.com:9060", TLSContext: "cap", SIP: true, CaptureID: 2001}}}
	return c
}

func captureFiles(t *testing.T, c config.Config, keys map[string]string) Files {
	t.Helper()
	f, err := KamailioWith(c, licenseWith(), Runtime{CaptureKeys: keys})
	if err != nil {
		t.Fatalf("%v", err)
	}
	return f
}

func TestWithoutACaptureSectionNothingOfItIsRendered(t *testing.T) {
	f := captureFiles(t, base(), nil)
	for n, s := range f {
		for _, w := range []string{"siptrace", "mqueue", "CAPTURE", "homer", "capture"} {
			if strings.Contains(s, w) {
				t.Errorf("%s has %q", n, w)
			}
		}
	}
	if _, ok := f[CaptureKeyFile]; ok {
		t.Error("a secret file without a feed")
	}
}

func TestACaptureFeedIsRenderedWithTheCopyBuiltByTheScript(t *testing.T) {
	f := captureFiles(t, captureRenderConfig(), nil)
	k := f["kamailio.cfg"]
	for _, w := range []string{
		`loadmodule "siptrace.so"`, `modparam("siptrace", "hep_mode_on", 1)`, `modparam("siptrace", "hep_version", 3)`, `modparam("siptrace", "hep_capture_id", 2001)`,
		`modparam("siptrace", "trace_to_database", 0)`, `name=cap0;size=512;`, `route=CAPTURE_SEND0;`, `route[CAPTURE_SIP]`, `onsend_route {`,
		`event_route[core:pre-routing] {` + "\n\troute(CAPTURE_RX);", `sip:capture.example.com:9060;transport=tls`, `$xavp(tls=>server_id) = "cap-ops"`,
		`cap_ops_drop_queue`, `cap_ops_drop_rate`, `cap_ops_drop_size`, `cap_ops_sent`, `cap_ops_down`, `cap_ops_drop_down`,
	} {
		if !strings.Contains(k, w) {
			t.Errorf("kamailio.cfg lacks %q", w)
		}
	}
	// the feed's TLS profile
	tl := f["tls.cfg"]
	for _, w := range []string{"server_id = cap-ops", "server_name = capture.example.com", "verify_certificate = yes", "ca_list = /etc/osbc/tls/cap-ca.pem"} {
		if !strings.Contains(tl, w) {
			t.Errorf("tls.cfg lacks %q", w)
		}
	}
}

// The privacy default: a feed without include_bodies is given the headers, cut where the body the parser found begins; a message whose body cannot be read is not
// copied to it at all. A feed with include_bodies gets the message as it is.
func TestTheCopyHasNoBodyUnlessTheFeedAsksForOne(t *testing.T) {
	c := captureRenderConfig()
	c.Capture.Feeds = append(c.Capture.Feeds, config.CaptureFeed{Name: "full", Type: config.CaptureTypeHEP, Address: "capture2.example.com", TLSContext: "cap", SIP: true, IncludeBodies: true, CaptureID: 2001})
	k := captureFiles(t, c, nil)["kamailio.cfg"]
	if !strings.Contains(k, `$var(ch) = $(mb{s.substr,0,$var(cn)});`) || !strings.Contains(k, `$var(cn) = $ml - $(rb{s.len});`) {
		t.Error("the headers-only copy is not cut at the body")
	}
	if !strings.Contains(k, `if ($rb != $null) {`) {
		t.Error("a message with a body the parser cannot read is not withheld")
	}
	ops := k[strings.Index(k, "# feed ops"):strings.Index(k, "# feed full")]
	full := k[strings.Index(k, "# feed full"):]
	full = full[:strings.Index(full, "\n}\n")]
	if !strings.Contains(ops, `mq_add("cap0", "$var(ck)", "$var(ch)")`) || strings.Contains(ops, `"$mb"`) {
		t.Errorf("the feed without bodies is given something that is not the headers:\n%s", ops)
	}
	if !strings.Contains(full, `mq_add("cap1", "$var(ck)", "$mb")`) {
		t.Errorf("the feed with bodies is not given the message:\n%s", full)
	}
}

func TestTheCopyNeverChangesTheRealMessage(t *testing.T) {
	k := captureFiles(t, captureRenderConfig(), nil)["kamailio.cfg"]
	s := k[strings.Index(k, "route[CAPTURE_RX]"):]
	for _, w := range []string{"msg_apply_changes", "remove_body", "set_body", "subst(", "append_to_reply", "drop;", "exit;", "$mb ="} {
		if strings.Contains(s[:strings.Index(s, "route[CAPTURE_SEND0]")], w) {
			t.Errorf("the capture routes use %q", w)
		}
	}
}

func TestAFeedThatDoesNotAnswerIsLeftAlone(t *testing.T) {
	k := captureFiles(t, captureRenderConfig(), nil)["kamailio.cfg"]
	for _, w := range []string{`$sht(capdown=>ops) = $TV(s) + 10;`, `$TV(s) - $var(t0) >= 2`, `"capdown=>size=2;"`} {
		if !strings.Contains(k, strings.ReplaceAll(w, `"capdown=>size=2;"`, `capdown=>size=2;`)) {
			t.Errorf("no %q", w)
		}
	}
	// a datagram is never held: only a connection can be unreachable
	c := captureRenderConfig()
	c.Capture.Feeds[0].Transport, c.Capture.Feeds[0].TLSContext, c.Capture.Feeds[0].InsecurePlaintext = config.CaptureUDP, "", true
	u := captureFiles(t, c, nil)["kamailio.cfg"]
	if strings.Contains(u, "cap_ops_down") && strings.Contains(u, `$sht(capdown=>ops) = $TV(s)`) {
		t.Error("a udp feed can be down")
	}
	if !strings.Contains(u, "cap_ops_errors") {
		t.Error("a udp feed does not count a failed send")
	}
	if strings.Contains(u, `server_id = "cap-ops"`) {
		t.Error("a udp feed picks a tls profile")
	}
}

func TestTheRateCapOfEachFeedIsInTheScript(t *testing.T) {
	c := captureRenderConfig()
	c.Capture.Feeds[0].MaxPPS = 123
	k := captureFiles(t, c, nil)["kamailio.cfg"]
	if !strings.Contains(k, `$var(crn) > 123`) {
		t.Error("the cap is not 123")
	}
}

func TestThePasswordIsInAFileOfItsOwnAndNowhereElse(t *testing.T) {
	c := captureRenderConfig()
	c.Capture.Feeds[0].AuthKeyFile = "/etc/osbc-capture/ops.secret"
	const pw = "S3cr3t.Key-Value"
	f := captureFiles(t, c, map[string]string{"/etc/osbc-capture/ops.secret": pw})
	if got := f[CaptureKeyFile]; !strings.Contains(got, `modparam("siptrace", "auth_key", "`+pw+`")`) {
		t.Errorf("secret file: %q", got)
	}
	for n, s := range f {
		if n != CaptureKeyFile && strings.Contains(s, pw) {
			t.Errorf("the password is in %s", n)
		}
	}
	if !strings.Contains(f["kamailio.cfg"], `include_file "capture-secret.cfg"`) {
		t.Error("the secret file is not included")
	}
	// no password, or one that is not the allowed characters: the feed is rendered switched off, with no secret file, and the rest is installed (a standby that
	// lacks the file must still take the configuration)
	for name, keys := range map[string]map[string]string{"missing": nil, "empty": {"/etc/osbc-capture/ops.secret": ""},
		"quote": {"/etc/osbc-capture/ops.secret": `a"b`}, "dollar": {"/etc/osbc-capture/ops.secret": "a$(x)"}, "newline": {"/etc/osbc-capture/ops.secret": "a\nb"},
		"backslash": {"/etc/osbc-capture/ops.secret": `a\b`}, "long": {"/etc/osbc-capture/ops.secret": strings.Repeat("a", 65)}} {
		f, err := KamailioWith(c, licenseWith(), Runtime{CaptureKeys: keys})
		if err != nil || f == nil {
			t.Errorf("%s: the configuration is not rendered: %v", name, err)
			continue
		}
		if _, ok := f[CaptureKeyFile]; ok || strings.Contains(f["kamailio.cfg"], "include_file \""+CaptureKeyFile) {
			t.Errorf("%s: a secret file is made from a password that is not one", name)
		}
		k := f["kamailio.cfg"]
		if !strings.Contains(k, "route[CAPTURE_SEND0] {\n\tif ($sht(capdown=>ops-nokey) != $TV(s)) {\n\t\t$sht(capdown=>ops-nokey) = $TV(s);\n\t\t$var(sk) = \"cap_ops_down\";") || strings.Contains(k, "sip_trace_msg") {
			t.Errorf("%s: the feed is not switched off and counted as down", name)
		}
		if strings.Contains(k, `mq_add("cap0"`) {
			t.Errorf("%s: a copy is queued for a feed that has no password", name)
		}
	}
}

func TestTheRelaySendsItsRTCPToTheFeedThatCarriesIt(t *testing.T) {
	c := captureRenderConfig()
	c.Capture.Feeds = append(c.Capture.Feeds, config.CaptureFeed{Name: "stats", Type: config.CaptureTypeHEP, Address: "198.51.100.30:9061", Transport: config.CaptureTCP, InsecurePlaintext: true, RTCP: true, CaptureID: 77})
	r := "\n" + captureFiles(t, c, nil)["rtpengine.conf"] // each setting is on a line of its own, not a comment
	for _, w := range []string{"\nhomer = 198.51.100.30:9061\n", "\nhomer-protocol = tcp\n", "\nhomer-id = 77\n"} {
		if !strings.Contains(r, w) {
			t.Errorf("rtpengine.conf lacks %q", w)
		}
	}
	// a feed with sip only leaves the relay alone, and the key of a feed is never in the relay's file
	if strings.Contains(captureFiles(t, captureRenderConfig(), nil)["rtpengine.conf"], "homer") {
		t.Error("the relay sends statistics for a feed that does not carry them")
	}
	c.Capture.Feeds[1].Address = "[2001:db8::30]:9061"
	if !strings.Contains(captureFiles(t, c, nil)["rtpengine.conf"], "homer = [2001:db8::30]:9061\n") {
		t.Error("an IPv6 receiver is not in brackets")
	}
}

func TestACaptureFeedDoesNotNeedALicense(t *testing.T) {
	if _, err := KamailioFor(captureRenderConfig(), licenseWith()); err != nil && errors.Is(err, ErrNotLicensed) {
		t.Fatal(err)
	}
}

func TestEveryNameInTheScriptComesFromAValidatedFeed(t *testing.T) {
	c := captureRenderConfig()
	c.Capture.Feeds[0].Name = `x"; exit; "`
	if _, err := KamailioWith(c, licenseWith(), Runtime{}); !errors.Is(err, config.ErrInvalid) {
		t.Fatalf("%v", err)
	}
	c = captureRenderConfig()
	c.Capture.Feeds[0].Address = "capture.example.com:9060\"); exit; (\""
	if _, err := KamailioWith(c, licenseWith(), Runtime{}); !errors.Is(err, config.ErrInvalid) {
		t.Fatalf("%v", err)
	}
}

func TestTheFirewallLetsACopyLeaveByItsLinkOnly(t *testing.T) {
	c := captureRenderConfig()
	c.Interfaces = []config.Interface{
		{Name: "mgmt0", Kind: config.KindEthernet, Role: config.RoleManagement, Addresses: []string{"203.0.113.5/24"}, AllowedSources: []string{"203.0.113.0/24"}},
		{Name: "svc0", Kind: config.KindEthernet, Role: config.RoleService, Addresses: []string{"192.0.2.10/24", "192.0.2.11/24"}, Gateway: "192.0.2.1", DefaultRoute: true},
	}
	c.Listen = config.Listen{Address: "192.0.2.10", UDPPort: 5060, TCPPort: 5060, TLSPort: 5061, TLSContext: "cap"}
	c.RTPEngine.MediaAddresses = []string{"192.0.2.11"}
	c.Trunks = []config.Trunk{{Name: "carrier-a", Host: "192.0.2.77", Port: 5060, Transport: "udp"}}
	c.Routes = []config.Route{{Name: "us", Prefix: "1", Trunk: "carrier-a"}}
	c.Capture.Feeds = []config.CaptureFeed{{Name: "ops", Type: config.CaptureTypeHEP, Address: "198.51.100.20:9060", TLSContext: "cap", SIP: true, Interface: "svc0"}}
	fw := Firewall(c)
	if !strings.Contains(fw, `ip daddr 198.51.100.20 tcp dport 9060 oifname != "svc0" drop`) || !strings.Contains(fw, "type filter hook output") {
		t.Errorf("the output chain: %s", fw)
	}
	c.Capture = nil
	if strings.Contains(Firewall(c), "hook output") {
		t.Error("an output chain without a feed")
	}
}

// The consumer reads the clock afresh ($Ts is the time the message came in, and is the same all through a run), drains the queue for a span of time and not for a
// number of items, and counts a full queue itself (mq_add on a full queue drops the oldest and still succeeds).
func TestTheConsumerUsesAFreshClockAndATimeBudgetAndCountsAFullQueue(t *testing.T) {
	k := captureFiles(t, captureRenderConfig(), nil)["kamailio.cfg"]
	i := strings.Index(k, "route[CAPTURE_SEND0]")
	if i < 0 {
		t.Fatal("no consumer")
	}
	send := k[i:]
	if j := strings.Index(send, "\n}\n"); j > 0 {
		send = send[:j]
	}
	if strings.Contains(send, "$Ts") {
		t.Error("the consumer reads $Ts, which does not change during a run")
	}
	if !strings.Contains(send, "$var(el) < ") {
		t.Error("the consumer does not drain for a span of time")
	}
	k2 := k[strings.Index(k, "route[CAPTURE_SIP]"):]
	if !strings.Contains(k2, "if ($mq_size(cap0) >= 512) {") || strings.Index(k2, "$mq_size(cap0)") > strings.Index(k2, "mq_add(") {
		t.Error("a full queue is not counted before the add")
	}
	if !strings.Contains(k2[strings.Index(k2, "$mq_size(cap0)"):], "cap_ops_drop_queue") {
		t.Error("a full queue is not counted as a queue drop")
	}
}

// Kamailio stops a while loop of a script at 100 turns (max_while_loops: "runaway while"), logs an error and leaves the route. Every loop the consumer renders
// has a counter that ends it well under that, and the consumer does not spin on an empty queue.
func TestEveryLoopOfTheConsumerIsBoundedBelowTheKamailioLimit(t *testing.T) {
	k := captureFiles(t, captureRenderConfig(), nil)["kamailio.cfg"]
	i := strings.Index(k, "route[CAPTURE_SEND0]")
	if i < 0 {
		t.Fatal("no consumer")
	}
	send := k[i:]
	if j := strings.Index(send, "\n}\n"); j > 0 {
		send = send[:j]
	}
	whiles := regexp.MustCompile(`while \(([^\n]*)\) \{`).FindAllStringSubmatch(send, -1)
	if len(whiles) == 0 {
		t.Fatal("no loop in the consumer")
	}
	for _, w := range whiles {
		m := regexp.MustCompile(`\$var\((\w+)\) < (\d+)`).FindAllStringSubmatch(w[1], -1)
		ok := false
		for _, c := range m {
			if n, _ := strconv.Atoi(c[2]); n > 0 && n < 100 && c[1] != "el" {
				ok = true
			}
		}
		if !ok {
			t.Errorf("a loop with no counter under 100: while (%s)", w[1])
		}
	}
	// an empty queue ends the inner loop at once and the consumer sleeps: it does not spin
	if !strings.Contains(send, "usleep(") {
		t.Error("an empty queue is not waited on")
	}
}

// The timer of a consumer sleeps its interval after each run (mode 1), so the interval is a tenth of a second and not a second (the copies that arrive meanwhile
// wait in a queue of 512); the inner loop is bound by the time budget as well as by its turns (a receiver that takes a second to answer would hold the process for
// eighty sends); the check of the queue and the add are one step under a lock, so that two workers at the last place do not push the oldest copy out uncounted;
// and a copy offered to a feed is counted, so that sent plus dropped can be set against what was offered.
func TestTheConsumerTimerBudgetLockAndOfferedCounter(t *testing.T) {
	k := captureFiles(t, captureRenderConfig(), nil)["kamailio.cfg"]
	if !strings.Contains(k, `name=cap0;interval=100000u;mode=1;`) {
		t.Error("the timer of a consumer is not a tenth of a second")
	}
	send := k[strings.Index(k, "route[CAPTURE_SEND0]"):]
	if j := strings.Index(send, "\n}\n"); j > 0 {
		send = send[:j]
	}
	inner := regexp.MustCompile(`while \(\$var\(more\) == 1[^\n]*\) \{`).FindString(send)
	if !strings.Contains(inner, "$var(i) < 80") || !strings.Contains(inner, "$var(el) < ") {
		t.Errorf("the inner loop is not bound by turns and by time: %q", inner)
	}
	sip := k[strings.Index(k, "route[CAPTURE_SIP]"):]
	lock, size, add, unlock := strings.Index(sip, `sht_lock("capdown=>mq0")`), strings.Index(sip, "$mq_size(cap0)"), strings.Index(sip, `mq_add("cap0"`), strings.Index(sip, `sht_unlock("capdown=>mq0")`)
	if lock < 0 || lock >= size || size >= add || add >= unlock {
		t.Errorf("the check of the queue and the add are not one step under a lock: %d %d %d %d", lock, size, add, unlock)
	}
	if !strings.Contains(sip, `"cap_ops_offered"`) {
		t.Error("an offered copy is not counted")
	}
}
