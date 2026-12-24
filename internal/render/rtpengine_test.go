// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// The template is the packaged file: a change to one without the other fails here.
func TestTheRTPEngineTemplateIsThePackagedFile(t *testing.T) {
	b, err := os.ReadFile("../../packaging/rtpengine/rtpengine.conf")
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != rtpengineTemplate {
		t.Fatal("internal/render/rtpengine_template.go differs from packaging/rtpengine/rtpengine.conf: copy the file into the constant")
	}
	if strings.Count(rtpengineTemplate, rtpengineInterfacePlaceholder) != 1 {
		t.Fatal("the packaged file must hold the interface placeholder line exactly once")
	}
}

// The media relay advertises the addresses the configuration names, and nothing else (they are what every SDP is checked against). They are
// on ONE line: the daemon keeps only the last of several "interface" lines. (Two addresses of one family are realms with names: which one a side gets is a choice.)
func TestTheRelayIsConfiguredWithTheMediaAddresses(t *testing.T) {
	c := base()
	c.RTPEngine.MediaAddresses = []string{"192.0.2.10", "2001:db8::10", "192.0.2.11"}
	got := mustRender(t, c)["rtpengine.conf"]
	if strings.Count(got, "\ninterface = ") != 1 || !strings.Contains(got, "\ninterface = m0/192.0.2.10;m1/2001:db8::10;m2/192.0.2.11\n") {
		t.Errorf("want one interface line holding every address:\n%s", got)
	}
	if strings.Contains(got, "interface = 127.0.0.1") {
		t.Error("the placeholder interface is still there")
	}
	if !strings.Contains(got, "\ntimeout = 43500\n") || !strings.Contains(got, "\nsilent-timeout = 43500\n") || !strings.Contains(got, "\nfinal-timeout = 43960\n") {
		t.Error("the relay's timeouts must follow the longest call the SBC allows (12 h by default, and 5 minutes more) and its sessions have a hard limit above it")
	}
}

// The ng port is the one of the configured socket, which is the one Kamailio is told.
func TestTheRelayListensOnThePortOfTheSocket(t *testing.T) {
	c := base()
	c.RTPEngine.Socket = "udp:127.0.0.1:2223"
	f := mustRender(t, c)
	if !strings.Contains(f["rtpengine.conf"], "\nlisten-ng = 127.0.0.1:2223\n") || strings.Contains(f["rtpengine.conf"], "listen-ng = 127.0.0.1:22222") {
		t.Errorf("listen-ng:\n%s", f["rtpengine.conf"])
	}
	if !strings.Contains(f["rtpengine.conf"], "\nlisten-tcp-ng = 127.0.0.1:2223\n") || strings.Contains(f["rtpengine.conf"], "listen-tcp-ng = 127.0.0.1:22222") {
		t.Errorf("the TCP port of the relay (for the reaper) is not the UDP one:\n%s", f["rtpengine.conf"])
	}
	if !strings.Contains(f["kamailio.cfg"], "udp:127.0.0.1:2223") {
		t.Error("Kamailio must be told the same socket")
	}
}

// A relay on another host is configured where it runs: nothing is written here for it.
func TestARemoteRelayHasNoLocalConfiguration(t *testing.T) {
	for _, sock := range []string{"udp:media.example.com:22222", "udp:192.0.2.50:22222"} {
		c := base()
		c.RTPEngine.Socket = sock
		if _, ok := mustRender(t, c)["rtpengine.conf"]; ok {
			t.Errorf("%s: a local relay file was rendered", sock)
		}
		if LocalRelay(c) {
			t.Errorf("%s is not a local relay", sock)
		}
	}
	for sock, want := range map[string]bool{"udp:localhost:22222": true, "udp:127.0.0.2:22222": true, "udp:127.0.0.1:22222": true, "udp:10.0.0.1:22222": false} {
		c := base()
		c.RTPEngine.Socket = sock
		if LocalRelay(c) != want {
			t.Errorf("%s: LocalRelay = %v", sock, !want)
		}
	}
	for _, sock := range []string{"udp:localhost:2225", "udp:LOCALHOST:2225"} {
		c := base()
		c.RTPEngine.Socket = sock
		if !LocalRelay(c) || !strings.Contains(mustRender(t, c)["rtpengine.conf"], "\nlisten-ng = 127.0.0.1:2225\n") {
			t.Errorf("%s is the local relay, listening on 127.0.0.1", sock)
		}
	}
	c := base()
	c.RTPEngine.Socket = "udp:127.0.0.2:2224"
	if !strings.Contains(mustRender(t, c)["rtpengine.conf"], "\nlisten-ng = 127.0.0.2:2224\n") {
		t.Error("the relay must listen where the socket says")
	}
	if !LocalRelay(base()) {
		t.Error("the default socket is a local relay")
	}
}

func TestInstallPathOfTheRelayConfig(t *testing.T) {
	if RTPEngineConfPath != "/etc/rtpengine/rtpengine.conf" {
		t.Error(RTPEngineConfPath)
	}
}

// An emergency call is never cut because it went quiet (NENA-STA-020: a silent call is interrogated by the call taker, it is not released
// by the network). The relay cannot be told a timeout per call, so its timeouts are never shorter than the longest call the SBC allows:
// the call ends by a BYE, or by the cap on its length, and the relay then lets the session go.
func TestTheRelayNeverEndsAQuietCallBeforeTheCapOnItsLength(t *testing.T) {
	for _, secs := range []int{0, 3600, 7200, 172800} {
		c := base()
		c.Timers.MaxCallSeconds = secs
		want := c.Timers.MaxCall() + 300
		got := mustRender(t, c)["rtpengine.conf"]
		final := c.Timers.Ring() + ackWaitSeconds + c.Timers.MaxCall() + 300
		if line := "\nfinal-timeout = " + strconv.Itoa(final) + "\n"; !strings.Contains(got, line) || strings.Count(got, "\nfinal-timeout = ") != 1 {
			t.Errorf("max_call_seconds %d: want %q in\n%s", secs, strings.TrimSpace(line), got)
		}
		for _, key := range []string{"timeout", "silent-timeout"} {
			line := "\n" + key + " = " + strconv.Itoa(want) + "\n"
			if !strings.Contains(got, line) {
				t.Errorf("max_call_seconds %d: want %q in\n%s", secs, strings.TrimSpace(line), got)
			}
			if strings.Count(got, "\n"+key+" = ") != 1 {
				t.Errorf("%s is set more than once", key)
			}
		}
	}
}

// A session that nothing released (an early-offer call that ended by a timer, not by a BYE) is released when its dialog ends. A call that
// route[ENDCALL] ends has already been released and marked.
func TestAnEarlyOfferSessionIsReleasedWhenItsDialogEndsUnlessABYEDidIt(t *testing.T) {
	k := mustRender(t, base())["kamailio.cfg"]
	end := between(k, "event_route[dialog:end] {", "\n}\n")
	for _, want := range []string{`$dlg_var(media) == "1" && $dlg_var(media_end) == $null`, `rtpengine_delete("call-id=$dlg(callid) from-tag=$dlg(from_tag)");`} {
		if !strings.Contains(end, want) {
			t.Errorf("the end of a dialog lacks %q:\n%s", want, end)
		}
	}
	// route[ENDCALL] ends the dialog itself, after it deleted the session: it marks the dialog so that the end does not delete again
	if n := strings.Count(k, `$dlg_var(media_end) = "1";`); n != 1 || !strings.Contains(between(k, "route[ENDCALL] {", "dlg_bye"), `$dlg_var(media_end) = "1";`) {
		t.Errorf("only route[ENDCALL] marks the dialog (%d marks)", n)
	}
}

// A delay on the end of a call (30 s by default) held the ports of thousands of ended calls under load, and the relay never carries a delayed end out for a session it
// loaded from the session database: the calls of a takeover kept their ports for half a day.
func TestAnEndedCallGivesItsPortsBackQuickly(t *testing.T) {
	if got := mustRender(t, base())["rtpengine.conf"]; strings.Count(got, "\ndelete-delay = 0\n") != 1 {
		t.Errorf("want delete-delay = 0:\n%s", got)
	}
}

// The file the relay reads is rendered from the template: the log level must survive the render, on a single SBC and on a node of a pair.
func TestTheRenderedRelayFileKeepsItsLogLevel(t *testing.T) {
	for name, pw := range map[string]string{"single": "", "pair": strings.Repeat("a", 64)} {
		out := rtpengineConf(base(), pw)
		if !regexp.MustCompile(`(?m)^log-level = 4$`).MatchString(out) {
			t.Errorf("%s: the rendered rtpengine.conf has no log-level = 4:\n%s", name, out)
		}
	}
}
