// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package siprec

import (
	"bytes"
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/relay"
)

// A recording server may take only some of the codecs of a call (RFC 3264, section 6.1). The relay refuses such an answer for a call that it set up itself, and the
// call was then not recorded.

const digits = "a=rtpmap:101 telephone-event/8000\r\na=fmtp:101 0-15\r\n"

// newCodecCall is newRigCall with the formats both sides declare.
func newCodecCall(t *testing.T, ng *relay.Client, id, formats, attrs string, secure bool) *rigCall {
	t.Helper()
	c := &rigCall{id: id, caller: udp(t), callee: udp(t), callerIsSecure: secure, lastAtA: -1, lastAtB: -1}
	sdp := func(conn *net.UDPConn) string {
		return strings.Replace(sdpFor(port(conn)), "RTP/AVP 0", "RTP/AVP "+formats, 1) + attrs
	}
	offer := map[string]any{"command": "offer", "call-id": id, "from-tag": "ft", "ICE": "remove", "sdp": sdp(c.caller)}
	if secure {
		offer["sdp"] = strings.Replace(sdp(c.caller), "RTP/AVP", "RTP/SAVP", 1) + sdesKey
		offer["transport-protocol"] = "RTP/AVP"
	}
	off, err := ng.Do(context.Background(), offer)
	if err != nil {
		t.Fatal(err)
	}
	ans, err := ng.Do(context.Background(), map[string]any{"command": "answer", "call-id": id, "from-tag": "ft", "to-tag": "tt", "ICE": "remove", "sdp": sdp(c.callee)})
	if err != nil {
		t.Fatal(err)
	}
	c.forCallee, c.forCaller = relayPorts(t, str(off, "sdp"))[0], relayPorts(t, str(ans, "sdp"))[0]
	return c
}

// recordedAs checks that every packet of the call comes to the recording server as it was sent, with the payload type pt.
func (c *rigCall) recordedAs(t *testing.T, pt byte, rec1, rec2 *net.UDPConn) {
	t.Helper()
	c.pt = pt
	drain(rec1)
	drain(rec2)
	c.talk(10)
	c.intact(t)
	for i, r := range []*net.UDPConn{rec1, rec2} {
		if i == 0 && c.callerIsSecure {
			continue // it only listens
		}
		buf := make([]byte, 2048)
		for k := range 10 {
			_ = r.SetReadDeadline(time.Now().Add(time.Second))
			n, _, err := r.ReadFromUDP(buf)
			if want := []byte{0xA1, 0xB2}[i]; err != nil || n != 172 || buf[1]&0x7f != pt || buf[12] != want {
				t.Fatalf("%s, payload type %d, side %d: packet %d has %d bytes and the payload type %d, %v", c.id, pt, i, k, n, buf[1]&0x7f, err)
			}
		}
	}
}

func plainService(ng *relay.Client, server string) (*Service, *Subscriber) {
	svc, media := rigService(ng, server), &Subscriber{Client: ng}
	svc.Group.Dialer.(*UDPDialer).Media = media
	return svc, media
}

func TestARecordingServerThatTakesSomeOfTheCodecsRecordsTheCall(t *testing.T) {
	if !rig(t) {
		return
	}
	ng, _, _ := node(t, 0)
	const amr = "a=rtpmap:104 AMR-WB/16000\r\na=fmtp:104 octet-align=1\r\n"
	for _, x := range []struct {
		name, formats, attrs, takes string
		sent                        []byte
		secure                      bool
	}{
		{"two codecs, one taken", "0 8", "", "0", []byte{0, 8, 0}, false},
		{"two codecs, the second taken", "0 8", "", "8", []byte{8, 0}, false},
		{"with digits, one taken", "0 8 101", digits, "0", []byte{0, 8, 101}, false},
		{"with digits, both taken without them", "0 8 101", digits, "0 8", []byte{0, 8, 101}, false},
		{"one codec with digits, taken without them", "0 101", digits, "0", []byte{0, 101}, false},
		{"a codec with parameters is not taken", "104 0 101", amr + digits, "0 101", []byte{0, 104, 101}, false},
		{"all taken", "0 8 101", digits, "0 8 101", []byte{0, 8, 101}, false},
		{"SRTP on a side", "0 8 101", digits, "0", []byte{0, 8, 101}, true},
	} {
		c := newCodecCall(t, ng, strings.NewReplacer(" ", "-", ",", "").Replace(x.name), x.formats, x.attrs, x.secure)
		c.talk(5)
		c.intact(t)
		before := ports(t)
		rec1, rec2 := udp(t), udp(t)
		addr, _ := recorderTaking(t, rec1, rec2, x.takes)
		svc, _ := plainService(ng, addr)
		st, err := svc.Start(context.Background(), c.request())
		if err != nil || !st.Recording {
			t.Errorf("%s: %+v %v: %v", x.name, st, err, st.why)
			continue
		}
		for _, pt := range x.sent {
			c.recordedAs(t, pt, rec1, rec2)
		}
		if err := svc.Stop(context.Background(), c.id); err != nil {
			t.Error(x.name, err)
		}
		c.talk(5)
		c.intact(t)
		if n := ports(t); n != before {
			t.Errorf("%s: %d ports after the recording, %d before", x.name, n, before)
		}
	}
}

// A server that takes nothing the call can use records nothing: the try fails, and leaves the call and the ports as they were.
func TestARecordingServerThatTakesNoneOfTheCodecsIsAFailedTry(t *testing.T) {
	if !rig(t) {
		return
	}
	ng, _, _ := node(t, 0)
	c := newCodecCall(t, ng, "none", "0 8 101", digits, false)
	c.talk(5)
	c.intact(t)
	before := ports(t)
	for _, takes := range []string{"18", "101", "97"} {
		addr, _ := recorderTaking(t, udp(t), udp(t), takes)
		svc, _ := plainService(ng, addr)
		if st, _ := svc.Start(context.Background(), c.request()); st.Recording || st.why == nil {
			t.Errorf("%q: %+v", takes, st)
		}
		c.talk(5)
		c.intact(t)
		if n := ports(t); n != before {
			t.Errorf("%q: %d ports, %d before", takes, n, before)
		}
	}
}

// The relay takes an answer with another transport than the offer's, or with a direction that receives nothing, says ok and sends nothing that can be used; one that
// declines a stream it refuses. Each is a failed try, by both ways of copying.
func TestAnAnswerThatGetsNoAudioIsAFailedTry(t *testing.T) {
	if !rig(t) {
		return
	}
	ng, _, _ := node(t, 0)
	kept := "0 PCMU/8000"
	for _, way := range []string{"subscribe", "legs"} {
		c := newCodecCall(t, ng, "nothing-"+way, "0", "", false)
		c.talk(5)
		c.intact(t)
		before := ports(t)
		for name, change := range map[string]*strings.Replacer{
			"SRTP":               strings.NewReplacer("RTP/AVP", "RTP/SAVP", "a=recvonly\r\n", "a=recvonly\r\n"+sdesKey),
			"DTLS":               strings.NewReplacer("RTP/AVP", "UDP/TLS/RTP/SAVP", "a=recvonly\r\n", "a=setup:active\r\na=fingerprint:sha-256 "+strings.Repeat("AA:", 31)+"AA\r\n"),
			"inactive":           strings.NewReplacer("recvonly", "inactive"),
			"sendonly":           strings.NewReplacer("recvonly", "sendonly"),
			"inactive session":   strings.NewReplacer("t=0 0\r\n", "t=0 0\r\na=inactive\r\n", "a=recvonly", "a=sendrecv"),
			"inactive, one side": strings.NewReplacer("a=recvonly\r\na=label:2", "a=inactive\r\na=label:2"),
		} {
			addr, _ := recorderAnswering(t, udp(t), udp(t), "0", change.Replace)
			svc, media := plainService(ng, addr)
			if way == "legs" {
				media.Pair = true
				media.Codecs = func(context.Context, string) (CallCodecs, error) { return CallCodecs{Caller: kept, Callee: kept}, nil }
			}
			if st, _ := svc.Start(context.Background(), c.request()); st.Recording || st.why == nil || svc.Stats().Unrecorded != 1 {
				t.Errorf("%s, %s: %+v", way, name, st)
			}
			c.talk(5)
			c.intact(t)
			if n := ports(t); n != before {
				t.Errorf("%s, %s: %d ports, %d before", way, name, n, before)
			}
		}
	}
}

// The call uses a codec that the recording server did not take: what it gets it need not be able to play, so the call counts as one that is not recorded. By both
// ways of copying.
func TestACallInACodecTheRecordingServerDidNotTakeIsSeen(t *testing.T) {
	if !rig(t) {
		return
	}
	ng, _, _ := node(t, 0)
	kept := "0 PCMU/8000|8 PCMA/8000|101 telephone-event/8000"
	for _, way := range []string{"subscribe", "legs"} {
		c := newCodecCall(t, ng, "unheard-"+way, "0 8 101", digits, false)
		c.talk(5)
		c.intact(t)
		rec1, rec2 := udp(t), udp(t)
		addr, _ := recorderTaking(t, rec1, rec2, "0")
		svc, media := plainService(ng, addr)
		if way == "legs" {
			media.Pair = true
			media.Codecs = func(context.Context, string) (CallCodecs, error) { return CallCodecs{Caller: kept, Callee: kept}, nil }
		}
		if st, err := svc.Start(context.Background(), c.request()); err != nil || !st.Recording {
			t.Fatalf("%s: %+v %v: %v", way, st, err, st.why)
		}
		c.recordedAs(t, 0, rec1, rec2)
		c.recordedAs(t, 101, rec1, rec2)
		svc.CheckHeard(context.Background(), media.Unheard)
		if n := svc.Stats().Unheard; n != 0 {
			t.Errorf("%s: a call in a codec that was taken counts as not recorded", way)
		}
		c.recordedAs(t, 8, rec1, rec2)
		c.recordedAs(t, 8, rec1, rec2)
		svc.CheckHeard(context.Background(), media.Unheard)
		if st := svc.Stats(); st.Unheard != 1 || st.UnheardEmergency != 1 {
			t.Errorf("%s: a call in a codec that was not taken: %+v", way, st)
		}
		for range 5 {
			c.recordedAs(t, 0, rec1, rec2)
		}
		svc.CheckHeard(context.Background(), media.Unheard)
		if n := svc.Stats().Unheard; n != 0 {
			t.Errorf("%s: the call is back in a codec that was taken and counts as not recorded", way)
		}
		_ = svc.Stop(context.Background(), c.id)
	}
}

// A relay that can transcode must not do it for the copy of a call: its own legs name the codec of the call, which asks for no transcoding. A codec and a
// telephone-event that the recording server did not take reach it as they were sent, and the call gets them as before (RFC 4733).
func TestACopyByLegsIsNeverTranscoded(t *testing.T) {
	if !rig(t) {
		return
	}
	ng, _, _ := node(t, 0)
	kept := "0 PCMU/8000|8 PCMA/8000|101 telephone-event/8000"
	for _, x := range []struct {
		name, formats, attrs string
		pt                   byte
		payload              []byte
	}{
		{"another-codec", "0 8", "", 8, bytes.Repeat([]byte{0x5A}, 160)},
		{"a-digit", "0 101", digits, 101, []byte{5, 10, 0, 160}},       // digit 5 goes on
		{"a-digit-ends", "0 101", digits, 101, []byte{5, 0x8a, 3, 32}}, // digit 5 ends
	} {
		c := newCodecCall(t, ng, "copy-"+x.name, x.formats, x.attrs, false)
		c.talk(5)
		c.intact(t)
		rec1, rec2 := udp(t), udp(t)
		addr, _ := recorderTaking(t, rec1, rec2, "0")
		svc, media := plainService(ng, addr)
		media.Pair = true
		media.Codecs = func(context.Context, string) (CallCodecs, error) { return CallCodecs{Caller: kept, Callee: kept}, nil }
		if st, err := svc.Start(context.Background(), c.request()); err != nil || !st.Recording {
			t.Fatalf("%s: %+v %v: %v", x.name, st, err, st.why)
		}
		c.recordedAs(t, 0, rec1, rec2)
		sent := append([]byte{0x80, x.pt, 0x03, 0xE8, 0, 0, 0x40, 0, 0, 0, 0, 42}, x.payload...)
		sendTo(c.caller, sent, c.at, c.forCaller)
		for who, conn := range map[string]*net.UDPConn{"the called side": c.callee, "the recording server": rec1} {
			buf := make([]byte, 2048)
			_ = conn.SetReadDeadline(time.Now().Add(time.Second))
			n, _, err := conn.ReadFromUDP(buf)
			// the sequence number and the source may be the relay's own: the type, the time and the payload are the call's
			if err != nil || n != len(sent) || buf[1]&0x7f != x.pt || !bytes.Equal(buf[4:8], sent[4:8]) || !bytes.Equal(buf[12:n], x.payload) {
				t.Errorf("%s: %s got % x (%v), sent % x", x.name, who, buf[:n], err, sent)
			}
		}
		_ = svc.Stop(context.Background(), c.id)
	}
}
