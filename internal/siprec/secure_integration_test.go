// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package siprec

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/relay"
)

// srtpPackets gives n packets of SRTP and the crypto line of their key. The rig has no cipher: another call at the relay encrypts them, for the side of it that is
// SRTP, with the key the relay chose for it.
func srtpPackets(t *testing.T, ng *relay.Client, n int, payload byte) (key string, packets [][]byte) {
	t.Helper()
	ctx := context.Background()
	far, near := udp(t), udp(t)
	off, err := ng.Do(ctx, map[string]any{"command": "offer", "call-id": "cipher", "from-tag": "ft", "ICE": "remove", "transport-protocol": "RTP/AVP", "sdp": strings.Replace(sdpFor(port(far)), "RTP/AVP", "RTP/SAVP", 1) + sdesKey})
	if err != nil {
		t.Fatal(err)
	}
	ans, err := ng.Do(ctx, map[string]any{"command": "answer", "call-id": "cipher", "from-tag": "ft", "to-tag": "tt", "ICE": "remove", "sdp": sdpFor(port(near))})
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range sdpLines(str(ans, "sdp")) {
		if strings.HasPrefix(l, "a=crypto:") {
			key = l + "\r\n"
		}
	}
	to := relayPorts(t, str(off, "sdp"))[0]
	buf := make([]byte, 2048)
	for i := range n {
		send(near, rtp(i, payload), to)
		_ = far.SetReadDeadline(time.Now().Add(2 * time.Second))
		k, _, err := far.ReadFromUDP(buf)
		if err != nil || k != 182 || key == "" {
			t.Fatalf("packet %d: %d bytes, %v, the key %q", i, k, err, key)
		}
		packets = append(packets, append([]byte(nil), buf[:k]...))
	}
	return key, packets
}

// The relay offers the audio of an SRTP side as SRTP. A recording server may take it so, or in the clear: the relay then decrypts it. Any other answer is a failed try.
func TestTheRecordingOfAnSRTPSide(t *testing.T) {
	if !rig(t) {
		return
	}
	ng, _, _ := node(t, 0)
	key, packets := srtpPackets(t, ng, 40, 0xA1)
	const mine = "a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVowMTIz\r\n"
	for name, x := range map[string]struct {
		first string // the transport, and what is added to the first section
		add   string
		size  int // of the packets that come (0: the try fails)
	}{
		"clear": {"RTP/AVP", "", 172}, "SRTP": {"RTP/SAVP", mine, 182}, "SRTP without a key": {"RTP/SAVP", "", 0},
		"DTLS": {"UDP/TLS/RTP/SAVP", "a=setup:active\r\na=fingerprint:sha-256 " + strings.Repeat("AA:", 31) + "AA\r\n", 0},
	} {
		c := &rigCall{id: "srtp-" + strings.ReplaceAll(name, " ", "-"), caller: udp(t), callee: udp(t), callerIsSecure: true, lastAtA: -1, lastAtB: -1}
		off, err := ng.Do(context.Background(), map[string]any{"command": "offer", "call-id": c.id, "from-tag": "ft", "ICE": "remove", "transport-protocol": "RTP/AVP", "sdp": strings.Replace(sdpFor(port(c.caller)), "RTP/AVP", "RTP/SAVP", 1) + key})
		if err != nil {
			t.Fatal(err)
		}
		ans, err := ng.Do(context.Background(), map[string]any{"command": "answer", "call-id": c.id, "from-tag": "ft", "to-tag": "tt", "ICE": "remove", "sdp": sdpFor(port(c.callee))})
		if err != nil {
			t.Fatal(err)
		}
		c.forCallee, c.forCaller = relayPorts(t, str(off, "sdp"))[0], relayPorts(t, str(ans, "sdp"))[0]
		rec1, rec2 := udp(t), udp(t)
		addr, msgs := recorderAnswering(t, rec1, rec2, "0", func(sdp string) string {
			i := strings.Index(sdp, "m=")
			return sdp[:i] + strings.Replace(strings.Replace(sdp[i:], "RTP/AVP", x.first, 1), "a=recvonly\r\n", x.add+"a=recvonly\r\n", 1)
		})
		svc, _ := plainService(ng, addr)
		st, err := svc.Start(context.Background(), c.request())
		if inv := strings.Join(msgs(), ""); !strings.Contains(inv, "RTP/SAVP") || !strings.Contains(inv, "a=crypto:") {
			t.Errorf("%s: offered\n%s", name, inv)
		}
		if err != nil || st.Recording != (x.size > 0) {
			t.Errorf("%s: %+v %v: %v", name, st, err, st.why)
		}
		for _, p := range packets {
			send(c.caller, p, c.forCaller)
			time.Sleep(5 * time.Millisecond)
		}
		c.sentA = len(packets)
		heard(t, name+": the callee", c.callee, &c.lastAtB, c.sentA, 0xA1, false)
		if x.size > 0 {
			gets(t, name, rec1, x.size, 0xA1)
		}
		c.talk(5)
		c.intact(t)
		if x.size > 0 {
			gets(t, name, rec2, 172, 0xB2)
		}
	}
}

// gets checks the first packet at a socket: its size, and whether it is the payload in the clear or not.
func gets(t *testing.T, what string, c *net.UDPConn, size int, payload byte) {
	t.Helper()
	buf := make([]byte, 2048)
	_ = c.SetReadDeadline(time.Now().Add(time.Second))
	n, _, err := c.ReadFromUDP(buf)
	if err != nil || n != size || (buf[12] == payload && buf[100] == payload) != (size == 172) {
		t.Errorf("%s: the recording server gets %d bytes (%x...), %v", what, n, buf[12:16], err)
	}
}
