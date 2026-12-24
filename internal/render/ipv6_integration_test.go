// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package render

import (
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// The signalling service really opens a listener on an IPv6 address next to the IPv4 one, and answers on it: a SIP request sent to [::1] gets an answer from the
// service (the address is not trusted, so the answer is a refusal: what is shown is that something is listening and the script runs for it). The sockets it reports
// are the ones configured, in both families.
func v6config(c *config.Config) {
	c.Listen.Addresses = []string{"::1"}
	c.RTPEngine.MediaAddresses = []string{"127.0.0.1", "::1"}
}

// sockets reads the output of `kamcmd core.sockets_list` as one "family proto address" for each socket.
func sockets(out string) map[string]bool {
	got := map[string]bool{}
	for _, blk := range strings.Split(out, "socket: {") {
		var af, proto, addr string
		for _, l := range strings.Split(blk, "\n") {
			k, v, ok := strings.Cut(strings.TrimSpace(l), ": ")
			if !ok {
				continue
			}
			switch k {
			case "af":
				af = v
			case "proto":
				proto = v
			case "address":
				addr = v
			}
		}
		if af != "" && proto != "" && addr != "" {
			got[af+" "+proto+" "+addr] = true
		}
	}
	return got
}

func TestTheSignallingServiceListensOnBothFamiliesAndAnswersOnTheIPv6One(t *testing.T) {
	s := startSBCConfig(t, v6config, nil)
	got := sockets(s.kamcmd("core.sockets_list"))
	for _, want := range []string{"IPv6 udp ::1", "IPv6 tcp ::1"} {
		if !got[want] {
			t.Errorf("the service has no socket %q: %v", want, got)
		}
	}
	v4 := 0
	for k := range got {
		if strings.HasPrefix(k, "IPv4 udp ") || strings.HasPrefix(k, "IPv4 tcp ") {
			v4++
		}
	}
	if v4 < 2 {
		t.Errorf("the IPv4 listeners are gone: %v", got)
	}
	out := v6options(t, s)
	if !strings.HasPrefix(out, "SIP/2.0 ") || !strings.Contains(out, "v6probe@x") {
		t.Errorf("no answer to this request on [::1]:5060: %q", out)
	}
}

// The probe can fail: the same configuration with only the listeners on ::1 taken out of the rendered file (the relay and the rest unchanged) gets no answer there.
func TestTheIPv6ProbeSeesNothingWhenTheIPv6ListenersAreRemovedFromTheRenderedFile(t *testing.T) {
	s := startSBCConfig(t, v6config, func(f Files) {
		var keep []string
		removed := 0
		for _, l := range strings.Split(f["kamailio.cfg"], "\n") {
			if strings.HasPrefix(l, "listen=") && strings.Contains(l, "::1") {
				removed++
				continue
			}
			keep = append(keep, l)
		}
		if removed < 2 {
			t.Fatalf("the rendered file has %d listen lines on ::1; update this test", removed)
		}
		f["kamailio.cfg"] = strings.Join(keep, "\n")
	})
	if out := v6options(t, s); out != v6none {
		t.Errorf("an answer on [::1]:5060 with no listener there: %q", out)
	}
}

// v6none is what the probe prints when nothing answers.
const v6none = "no answer"

// v6options sends one OPTIONS from an IPv6 socket to [::1]:5060 inside the container (one datagram: a shell's redirection writes a message a line at a time) and
// returns the start of the answer, or "no answer".
func v6options(t *testing.T, s *sbc) string { return v6optionsAt(t, s, "::1") }

func v6optionsAt(t *testing.T, s *sbc, address string) string {
	t.Helper()
	script := `import socket
req = ("OPTIONS sip:sbc@[::1]:5060 SIP/2.0\r\nVia: SIP/2.0/UDP [::1]:5999;branch=z9hG4bKv6probe;rport\r\nMax-Forwards: 70\r\n" +
       "From: <sip:p@[::1]>;tag=v6\r\nTo: <sip:sbc@[::1]>\r\nCall-ID: v6probe@x\r\nCSeq: 1 OPTIONS\r\nContent-Length: 0\r\n\r\n")
s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
s.settimeout(3)
s.bind(("::1", 5999))
s.sendto(req.encode(), ("::1", 5060))
try:
    print(s.recv(1500).decode(errors="replace"))
except socket.timeout:
    print("no answer")
`
	out, err := s.exec("python3", "-c", strings.ReplaceAll(script, "::1", address))
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	return strings.TrimSpace(out)
}
