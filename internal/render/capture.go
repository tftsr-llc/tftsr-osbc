// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// The capture feed (docs/CAPTURE.md): a copy of the SIP the signalling service receives and sends goes to the receivers of the feeds, and the media relay sends
// its RTCP statistics to the receiver of one feed.
//
// How the copy is made. The module that sends HEP (siptrace) takes the message as it is, bodies and all, when it traces a message itself. So the script does not
// ask it to: it builds the copy (the headers only, or the whole message when the feed asks for the bodies) and hands that to sip_trace_msg(), which sends what it
// is given. The real message is never touched. A copy leaves the processes that handle calls by way of a queue of its own for each feed (mqueue), and one process
// per feed takes the copies from the queue and sends them: a receiver that is slow, or does not answer, holds that process and nothing else, the queue fills, and
// the copies that do not fit are dropped and counted. A call never waits for a feed.
//
// A second sink coexists with the feeds (the i3 logging of docs/I3-LOGGING.md, slice 4): every sink is a captureSink, with its own queue, counters, process, and
// destination. The i3 sink is one more entry of captureSinks with the loopback address of its service and the bodies on; the producers, the consumers and the
// counters need no change.

// CaptureKeyFile is the generated file with the password of the receivers: it is not world readable.
const CaptureKeyFile = "capture-secret.cfg"

// Limits of the copy.
const (
	captureQueueSize  = 512    // copies a sink's queue holds
	captureMaxPayload = 8192   // a message longer than this is not copied (a queue of 512 of them takes 4 MB of shared memory, 16 MB for the 4 feeds)
	captureOuterTurns = 80     // turns of the outer loop of a consumer (Kamailio ends a while loop at 100 turns, and logs an error: both loops stay under it)
	captureInnerTurns = 80     // copies an inner turn takes from the queue at most, so that a run takes 6400 copies at most
	captureBudgetUs   = 500000 // one run of a consumer ends after this many microseconds of work (or when the queue is empty, after one 25 ms wait): the timer then starts again after captureTimerUs
	captureTimerUs    = 100000 // the timer of a consumer sleeps this long AFTER each run (rtimer mode 1): the queue of 512 copies holds what arrives meanwhile
	captureSlowSec    = 2      // a send that takes this many (whole) seconds of the clock or more is a feed that does not answer: one that takes a second can read as 0 or 1, so the limit is 2
	captureBackoffSec = 10     // how long a feed whose send failed is left alone (its copies are dropped and counted)
	captureProbeSec   = 5      // how often a connection's feed is asked whether it can be reached
)

// captureSink is one destination of the copy of the SIP.
type captureSink struct {
	Name     string
	Index    int
	URI      string // the destination as the sending module wants it: sip:HOST:PORT;transport=T
	Bodies   bool
	TLS      bool
	Conn     bool // tcp or tls: a send can fail or hold the process
	Rate     int
	ServerID string // the name of the client profile of tls.cfg
	NoKey    bool   // its password cannot be had on this host: nothing is copied to it and its timer counts it as down (the alarm), calls and the other feeds go on
	Probe    string // the shell command that says whether the receiver can be reached (prints ok): for a connection, "" for a datagram
}

// captureSinks are the sinks of the configuration's feeds that carry SIP, in the order written.
func captureSinks(c config.Config) []captureSink {
	if c.Capture == nil {
		return nil
	}
	contexts := map[string]config.TLSContext{}
	for _, tc := range c.TLSContexts {
		contexts[tc.Name] = tc
	}
	var out []captureSink
	for _, f := range c.Capture.Feeds {
		if !f.SIP {
			continue
		}
		host, port, _ := config.CaptureHostPort(f.Address)
		bare := host
		if strings.Contains(host, ":") {
			host = "[" + host + "]"
		}
		t := f.EffectiveTransport()
		s := captureSink{Name: f.Name, Index: len(out), URI: fmt.Sprintf("sip:%s:%d;transport=%s", host, port, t), Bodies: f.IncludeBodies,
			TLS: t == config.CaptureTLS, Conn: t != config.CaptureUDP, Rate: f.RatePPS(), ServerID: "cap-" + f.Name}
		switch t {
		case config.CaptureTCP:
			// a TCP connect, which is all a plain feed can be asked: the word ok is printed when it succeeds
			s.Probe = fmt.Sprintf("timeout 3 bash -c 'exec 3<>/dev/tcp/%s/%d' >/dev/null 2>&1 && echo ok", bare, port)
		case config.CaptureTLS:
			// a handshake that verifies the receiver's certificate against the context's CA (and shows the context's own, if it has one), as a send would
			tc := contexts[f.TLSContext]
			cmd := fmt.Sprintf("timeout 4 openssl s_client -connect %s:%d -CAfile %s -verify_return_error", host, port, tc.CAFile)
			if net.ParseIP(bare) == nil {
				cmd += " -servername " + bare
			}
			if tc.HasIdentity() {
				cmd += fmt.Sprintf(" -cert %s -key %s", tc.CertificateFile, tc.PrivateKeyFile)
			}
			s.Probe = cmd + " </dev/null >/dev/null 2>&1 && echo ok"
		}
		out = append(out, s)
	}
	return out
}

// captureSinksFor are the sinks with what the host could give them: a feed whose password file is missing or unreadable (a standby that does not have it) is
// marked, and is not copied to.
func captureSinksFor(c config.Config, rt Runtime) []captureSink {
	sinks := captureSinks(c)
	if path, ok := captureKeyOf(c); ok && !captureKeyOK.MatchString(rt.CaptureKeys[path]) {
		keyed := map[string]bool{}
		for _, f := range c.Capture.Feeds {
			keyed[f.Name] = f.AuthKeyFile != ""
		}
		for i := range sinks {
			sinks[i].NoKey = keyed[sinks[i].Name]
		}
	}
	return sinks
}

// captureKeyUsable says whether the password the feeds need (if any) is one the host gave.
func captureKeyUsable(c config.Config, rt Runtime) bool {
	path, ok := captureKeyOf(c)
	return !ok || captureKeyOK.MatchString(rt.CaptureKeys[path])
}

// captureSIP says whether any feed carries SIP.
func captureSIP(c config.Config) bool { return len(captureSinks(c)) > 0 }

// captureKeyOf is the password of the SIP feeds (they share one), as the host read it, and whether the feeds need one.
func captureKeyOf(c config.Config) (path string, needed bool) {
	if c.Capture == nil {
		return "", false
	}
	for _, f := range c.Capture.Feeds {
		if f.SIP && f.AuthKeyFile != "" {
			return f.AuthKeyFile, true
		}
	}
	return "", false
}

// captureKeyOK is a password the way it is written into a string of the script: letters, digits and a few signs, and nothing the script reads as anything else
// ($, quotes, backslash, white space).
var captureKeyOK = regexp.MustCompile(`^[A-Za-z0-9._~+=/-]{1,64}$`)

// captureHead is what goes with the modules and their parameters: the modules, the sending module's settings, one queue and one timer for each sink, and the table
// of the rate of each.
func captureHead(c config.Config, rt Runtime, hosts bool) (string, error) {
	sinks := captureSinks(c)
	if len(sinks) == 0 {
		return "", nil
	}
	var b strings.Builder
	b.WriteString("# The capture feed (docs/CAPTURE.md): the SIP copied to the receivers of the feeds. The copy is built by the script (route[CAPTURE_SIP]); the module only sends it.\n")
	b.WriteString("loadmodule \"siptrace.so\"\nloadmodule \"mqueue.so\"\nloadmodule \"cfgutils.so\"\n")
	if !hosts && captureConn(sinks) {
		b.WriteString("loadmodule \"exec.so\"\n")
	}
	b.WriteString("modparam(\"siptrace\", \"trace_to_database\", 0)\nmodparam(\"siptrace\", \"trace_on\", 1)\nmodparam(\"siptrace\", \"hep_mode_on\", 1)\n")
	first := c.Capture.Feeds[0]
	for _, f := range c.Capture.Feeds {
		if f.SIP {
			first = f
			break
		}
	}
	fmt.Fprintf(&b, "modparam(\"siptrace\", \"hep_version\", %d)\n", first.Version())
	if first.Version() == 2 {
		// HEP 2 is sent to the address that is a setting of the module (not the one a call to it names): it has one, which the config allows for one feed only
		fmt.Fprintf(&b, "modparam(\"siptrace\", \"duplicate_uri\", \"%s\")\n", sinks[0].URI)
	}
	if first.CaptureID != 0 {
		fmt.Fprintf(&b, "modparam(\"siptrace\", \"hep_capture_id\", %d)\n", first.CaptureID)
	}
	if _, ok := captureKeyOf(c); ok && captureKeyUsable(c, rt) {
		// the password is in a file of its own, which Kamailio's group reads and nobody else
		b.WriteString("include_file \"" + CaptureKeyFile + "\"\n")
	}
	b.WriteString("# The copies waiting to be sent, and the copies each second counted against the cap of the feed.\n")
	b.WriteString("modparam(\"htable\", \"htable\", \"caprate=>size=4;autoexpire=3;\")\nmodparam(\"htable\", \"htable\", \"capdown=>size=2;\")\n")
	for _, s := range sinks {
		fmt.Fprintf(&b, "modparam(\"mqueue\", \"mqueue\", \"name=cap%d;size=%d;\")\n", s.Index, captureQueueSize)
		fmt.Fprintf(&b, "modparam(\"rtimer\", \"timer\", \"name=cap%d;interval=%du;mode=1;\")\n", s.Index, captureTimerUs)
		fmt.Fprintf(&b, "modparam(\"rtimer\", \"exec\", \"timer=cap%d;route=CAPTURE_SEND%d;\")\n", s.Index, s.Index)
	}
	return b.String(), nil
}

// captureSecretFile is the file with the password of the receivers, or "" when no feed has one.
func captureSecretFile(c config.Config, rt Runtime) string {
	path, ok := captureKeyOf(c)
	if !ok || !captureKeyUsable(c, rt) {
		return ""
	}
	return "# Generated by tftsr-osbc. The password of the capture receivers: not world readable.\nmodparam(\"siptrace\", \"auth_key\", \"" + rt.CaptureKeys[path] + "\")\n"
}

// captureRoutes are the routes of the copy: what a process that handles a message calls, and what the process of each sink runs.
func captureRoutes(c config.Config, rt Runtime, withPreRouting, i3 bool) string {
	sinks := captureSinksFor(c, rt)
	if len(sinks) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString(`
# route[CAPTURE_RX] and onsend_route: every SIP message received, and every one this SBC forwards or answers by its transactions, is copied. The messages the SBC
# answers by itself (sl_send_reply) are not sent by a path the script can see: the request they answer is in the feed, they are not.
`)
	if withPreRouting {
		b.WriteString("event_route[core:pre-routing] {\n\troute(CAPTURE_RX);\n")
		if i3 {
			b.WriteString("\troute(I3_RX);\n")
		}
		b.WriteString("}\n")
	}
	b.WriteString(`route[CAPTURE_RX] {
	$var(caf) = $si;
	$var(cat) = $Ri;
	if ($var(caf) =~ ":") {
		$var(caf) = "[" + $var(caf) + "]";
	}
	if ($var(cat) =~ ":") {
		$var(cat) = "[" + $var(cat) + "]";
	}
	$var(cf) = $pr + ":" + $var(caf) + ":" + $sp;
	$var(ct) = $pr + ":" + $var(cat) + ":" + $Rp;
	route(CAPTURE_SIP);
}

onsend_route {
`)
	if i3 {
		b.WriteString("\troute(I3_TX);\n")
	}
	b.WriteString(`	$var(caf) = $sndfrom(ip);
	$var(cat) = $sndto(ip);
	if ($var(caf) =~ ":") {
		$var(caf) = "[" + $var(caf) + "]";
	}
	if ($var(cat) =~ ":") {
		$var(cat) = "[" + $var(cat) + "]";
	}
	$var(cpi) = $sndfrom(proto);
	route(CAPTURE_PROTO);
	$var(cf) = $var(cpn) + ":" + $var(caf) + ":" + $sndfrom(port);
	$var(cpi) = $sndto(proto);
	route(CAPTURE_PROTO);
	$var(ct) = $var(cpn) + ":" + $var(cat) + ":" + $sndto(port);
	route(CAPTURE_SIP);
}

# route[CAPTURE_PROTO]: the name of the protocol number $var(cpi) of a sending address (the number is what onsend_route has; the module wants the name).
route[CAPTURE_PROTO] {
	$var(cpn) = "udp";
	if ($var(cpi) == 2) {
		$var(cpn) = "tcp";
	}
	if ($var(cpi) == 3) {
		$var(cpn) = "tls";
	}
	if ($var(cpi) == 4) {
		$var(cpn) = "sctp";
	}
}

# route[CAPTURE_SIP]: $var(cf) and $var(ct) are where the message came from and went to. The copy with the headers only ends where the body the script's parser
# found begins; when the message has a body the parser cannot read ($rb is null), no feed that takes headers only gets a copy (the body could not be cut off).
route[CAPTURE_SIP] {
	if ($ci == $null || $rm == "KDMQ") {
		return;
	}
	$var(ch) = "";
	$var(chok) = 0;
	if ($rb != $null) {
		$var(cn) = $ml - $(rb{s.len});
		$var(ch) = $(mb{s.substr,0,$var(cn)});
		$var(chok) = 1;
	}
	$var(ck) = $var(cf) + " " + $var(ct) + " " + $ci;
`)
	for _, s := range sinks {
		if s.NoKey {
			fmt.Fprintf(&b, "\t# feed %s: its password file is not on this host: nothing is copied to it\n", s.Name)
			continue
		}
		payload, guard := "$var(ch)", "$var(chok) == 1"
		if s.Bodies {
			payload, guard = "$mb", "1 == 1"
		}
		fmt.Fprintf(&b, "\t# feed %s\n\t$var(sk) = \"cap_%s_offered\";\n\troute(STAT_INC);\n\tif (%s) {\n", s.Name, s.Name, guard)
		fmt.Fprintf(&b, "\t\tif ($ml > %d) {\n\t\t\t$var(sk) = \"cap_%s_drop_size\";\n\t\t\troute(STAT_INC);\n\t\t} else {\n", captureMaxPayload, s.Name)
		fmt.Fprintf(&b, "\t\t\t$var(crk) = \"%s-$Ts\";\n\t\t\tsht_lock(\"caprate=>$var(crk)\");\n\t\t\tif ($sht(caprate=>$var(crk)) == $null) {\n\t\t\t\t$sht(caprate=>$var(crk)) = 0;\n\t\t\t}\n\t\t\t$var(crn) = $shtinc(caprate=>$var(crk));\n\t\t\tsht_unlock(\"caprate=>$var(crk)\");\n", s.Name)
		fmt.Fprintf(&b, "\t\t\tif ($var(crn) > %d) {\n\t\t\t\t$var(sk) = \"cap_%s_drop_rate\";\n\t\t\t\troute(STAT_INC);\n\t\t\t} else {\n", s.Rate, s.Name)
		// the check of the queue and the add are one step under a lock: two workers at the last place would otherwise push the oldest copy out, uncounted
		fmt.Fprintf(&b, "\t\t\t\tsht_lock(\"capdown=>mq%d\");\n\t\t\t\t$var(cqf) = 0;\n\t\t\t\tif ($mq_size(cap%d) >= %d) {\n\t\t\t\t\t$var(cqf) = 1;\n\t\t\t\t} else {\n", s.Index, s.Index, captureQueueSize)
		fmt.Fprintf(&b, "\t\t\t\t\tif (!mq_add(\"cap%d\", \"$var(ck)\", \"%s\")) {\n\t\t\t\t\t\t$var(cqf) = 1;\n\t\t\t\t\t}\n\t\t\t\t}\n\t\t\t\tsht_unlock(\"capdown=>mq%d\");\n", s.Index, payload, s.Index)
		fmt.Fprintf(&b, "\t\t\t\tif ($var(cqf) == 1) {\n\t\t\t\t\t$var(sk) = \"cap_%s_drop_queue\";\n\t\t\t\t\troute(STAT_INC);\n\t\t\t\t}\n\t\t\t}\n\t\t}\n", s.Name)
		b.WriteString("\t} else {\n")
		fmt.Fprintf(&b, "\t\t$var(sk) = \"cap_%s_drop_size\";\n\t\troute(STAT_INC);\n\t}\n", s.Name)
	}
	b.WriteString("}\n")
	for _, s := range sinks {
		b.WriteString(captureSender(s))
	}
	return b.String()
}

// captureSender is the route the process of one sink runs every tenth of a second (the timer sleeps that long after each run): it takes what the queue holds for up
// to half a second, or waits 25 ms when it is empty, and goes back to the timer. A
// feed that does not answer (a send that fails, or takes a second or more) is left alone for captureBackoffSec seconds, and what is queued meanwhile is dropped and
// counted: the process is held by one send at most, and nothing else waits for it.
func captureSender(s captureSink) string {
	var b strings.Builder
	n := s.Name
	if s.NoKey { // the timer (every tenth of a second) counts the feed as down once a second: that is the alarm (capture.feed_unreachable) of a host that lacks the password file
		return fmt.Sprintf("\n# The feed %s has no password on this host: it is counted as down, and nothing is copied to it.\nroute[CAPTURE_SEND%d] {\n\tif ($sht(capdown=>%s-nokey) != $TV(s)) {\n\t\t$sht(capdown=>%s-nokey) = $TV(s);\n\t\t$var(sk) = \"cap_%s_down\";\n\t\troute(STAT_INC);\n\t}\n}\n", n, s.Index, n, n, n)
	}
	fmt.Fprintf(&b, "\n# The process of the feed %s.\nroute[CAPTURE_SEND%d] {\n", n, s.Index)
	if s.Probe != "" {
		// A connection that cannot be made does not show in a send (the module hands the message to the connection and returns): the feed is asked every 5 s whether it
		// can be reached, and while it cannot, its copies are dropped and counted. The probe holds this process, nothing else.
		fmt.Fprintf(&b, "\tif ($sht(capdown=>%s-next) == $null || $sht(capdown=>%s-next) <= $TV(s)) {\n\t\t$sht(capdown=>%s-next) = $TV(s) + %d;\n\t\t$avp(capok) = $null;\n\t\texec_avp(\"%s\", \"$avp(capok)\");\n", n, n, n, captureProbeSec, s.Probe)
		fmt.Fprintf(&b, "\t\tif ($avp(capok) == \"ok\") {\n\t\t\t$sht(capdown=>%s) = 0;\n\t\t} else {\n\t\t\t$sht(capdown=>%s) = $TV(s) + %d;\n\t\t\t$var(sk) = \"cap_%s_down\";\n\t\t\troute(STAT_INC);\n\t\t}\n\t\t$avp(capok) = $null;\n\t}\n", n, n, captureProbeSec+2, n)
	}
	// Two loops, each of fewer than 100 turns and each bound by the time budget: the outer one takes turns until the budget or captureOuterTurns, the inner one takes at
	// most captureInnerTurns copies from the queue in a turn and ends at the first look that finds it empty, after which the run ends with one 25 ms wait (the timer
	// starts it again captureTimerUs later). $var(el) is the microseconds the run has taken (the clock of the seconds alone is too coarse for a budget under a second).
	fmt.Fprintf(&b, "\t$var(ts) = $TV(s);\n\t$var(tu) = $TV(u);\n\t$var(el) = 0;\n\t$var(o) = 0;\n\t$var(idle) = 0;\n\twhile ($var(o) < %d && $var(idle) == 0 && $var(el) < %d) {\n\t\t$var(o) = $var(o) + 1;\n\t\t$var(i) = 0;\n\t\t$var(more) = 1;\n\t\twhile ($var(more) == 1 && $var(i) < %d && $var(el) < %d) {\n\t\t\t$var(i) = $var(i) + 1;\n", captureOuterTurns, captureBudgetUs, captureInnerTurns, captureBudgetUs)
	fmt.Fprintf(&b, "\t\t\tif (mq_fetch(\"cap%d\")) {\n", s.Index)
	fmt.Fprintf(&b, "\t\t\tif ($sht(capdown=>%s) != $null && $sht(capdown=>%s) > $TV(s)) {\n\t\t\t\t$var(sk) = \"cap_%s_drop_down\";\n\t\t\t\troute(STAT_INC);\n\t\t\t} else {\n", n, n, n)
	fmt.Fprintf(&b, "\t\t\t\t$var(k) = $mqk(cap%d);\n\t\t\t\t$var(f) = $(var(k){s.select,0, });\n\t\t\t\t$var(t) = $(var(k){s.select,1, });\n\t\t\t\t$var(c) = $(var(k){s.select,2, });\n", s.Index)
	if s.TLS {
		fmt.Fprintf(&b, "\t\t\t\t$xavp(tls=>server_id) = \"%s\";\n", s.ServerID)
	}
	fmt.Fprintf(&b, "\t\t\t\t$var(t0) = $TV(s);\n\t\t\t\t$var(r) = sip_trace_msg(\"$mqv(cap%d)\", \"$var(f)\", \"$var(t)\", \"%s\", \"$var(c)\");\n", s.Index, s.URI)
	cond, onFail := "$var(r) < 0", ""
	if s.Conn { // a datagram is never slow: only a connection can hold the process
		cond = fmt.Sprintf("$var(r) < 0 || $TV(s) - $var(t0) >= %d", captureSlowSec)
		onFail = fmt.Sprintf("\t\t\t\t\t$sht(capdown=>%s) = $TV(s) + %d;\n\t\t\t\t\t$var(sk) = \"cap_%s_down\";\n\t\t\t\t\troute(STAT_INC);\n", n, captureBackoffSec, n)
	} else {
		onFail = "\t\t\t\t\t$var(sk) = \"cap_" + n + "_errors\";\n\t\t\t\t\troute(STAT_INC);\n"
	}
	fmt.Fprintf(&b, "\t\t\t\tif (%s) {\n%s\t\t\t\t} else {\n\t\t\t\t\t$var(sk) = \"cap_%s_sent\";\n\t\t\t\t\troute(STAT_INC);\n\t\t\t\t}\n", cond, onFail, n)
	b.WriteString("\t\t\t}\n\t\t\t} else {\n\t\t\t\t$var(more) = 0;\n\t\t\t}\n\t\t\t$var(el) = ($TV(s) - $var(ts)) * 1000000 + $TV(u) - $var(tu);\n\t\t}\n\t\tif ($var(i) == 1 && $var(more) == 0) {\n\t\t\tusleep(25000);\n\t\t\t$var(idle) = 1;\n\t\t}\n\t}\n}\n")
	return b.String()
}

// captureRTCP is the lines of the media relay's configuration that send its RTCP statistics to the receiver of the feed that carries them, or "". The relay's
// options are named after one receiver (homer, homer-protocol, homer-id: the names of its manual); they are the only ones it has, and they send HEP 3.
func captureRTCP(c config.Config) string {
	if c.Capture == nil {
		return ""
	}
	for _, f := range c.Capture.Feeds {
		if !f.RTCP {
			continue
		}
		host, port, _ := config.CaptureHostPort(f.Address)
		if strings.Contains(host, ":") {
			host = "[" + host + "]"
		}
		s := "\n# CONFIG-ENGINE: the RTCP statistics go to the receiver of the capture feed " + f.Name + " (docs/CAPTURE.md).\n" +
			"homer = " + host + ":" + strconv.Itoa(port) + "\nhomer-protocol = " + f.EffectiveTransport() + "\n"
		if f.CaptureID != 0 {
			s += "homer-id = " + strconv.Itoa(f.CaptureID) + "\n"
		}
		return s
	}
	return ""
}

// captureTLS is the client profiles of tls.cfg for the feeds that use TLS: the receiver must show a certificate that verifies against the ca_file of the feed's
// context, and the context's own certificate (if it has one) is presented to it. Like a trunk's profile, it is picked by the id the sending route sets.
func captureTLS(c config.Config, rt Runtime) string {
	if c.Capture == nil {
		return ""
	}
	contexts := map[string]config.TLSContext{}
	for _, tc := range c.TLSContexts {
		contexts[tc.Name] = tc
	}
	var b strings.Builder
	for _, f := range c.Capture.Feeds {
		if !f.SIP || f.EffectiveTransport() != config.CaptureTLS {
			continue
		}
		tc := contexts[f.TLSContext]
		host, _, _ := config.CaptureHostPort(f.Address)
		name := host
		if net.ParseIP(host) != nil {
			name = f.Name + ".capture.invalid" // an address carries no name: the id picks the profile
		}
		fmt.Fprintf(&b, "\n# Capture feed %s (context %s): the receiver's certificate must verify against the CA file.\n[client:any]\nserver_name = %s\nserver_id = cap-%s\n", f.Name, tc.Name, name, f.Name)
		fmt.Fprintf(&b, "method = %s\nverify_certificate = yes\nrequire_certificate = yes\n", tlsMethod(tc))
		writeIdentity(&b, tc)
		if tc.CAFile != "" {
			writeCA(&b, tc, rt)
		}
	}
	return b.String()
}

// captureEgress is the output chain's rules of the firewall: the traffic to a receiver leaves by the link the feed names and by no other, so that a route that
// goes another way fails closed instead of sending the copy to a network that is not meant to see it. A feed that names a host is checked by the address it
// resolves to when the file is made; one the file cannot resolve (a name) is not ruled, and the docs say so.
func captureEgress(c config.Config) []string {
	if c.Capture == nil || len(c.Interfaces) == 0 {
		return nil
	}
	var out []string
	for _, f := range c.Capture.Feeds {
		host, port, _ := config.CaptureHostPort(f.Address)
		a, err := netip.ParseAddr(host)
		if err != nil || f.Interface == "" {
			continue
		}
		fam := "ip"
		if a.Is6() {
			fam = "ip6"
		}
		proto := "tcp"
		if f.EffectiveTransport() == config.CaptureUDP {
			proto = "udp"
		}
		out = append(out, fmt.Sprintf("%s daddr %s %s dport %d oifname != %q drop", fam, a, proto, port, f.Interface))
	}
	return out
}

// captureConn says whether a sink is a connection (its feed is asked whether it can be reached).
func captureConn(sinks []captureSink) bool {
	for _, s := range sinks {
		if s.Probe != "" {
			return true
		}
	}
	return false
}
