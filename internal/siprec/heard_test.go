// SPDX-License-Identifier: AGPL-3.0-only

package siprec

import (
	"context"
	"errors"
	"fmt"
	"net"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/relay"
)

const (
	codecOffer = "v=0\r\nc=IN IP4 192.0.2.1\r\nt=0 0\r\n" +
		"m=audio 20000 RTP/AVP 0 8 96 97 101\r\na=rtpmap:0 PCMU/8000\r\na=rtpmap:8 PCMA/8000\r\na=rtpmap:96 AMR/8000\r\na=fmtp:96 octet-align=1\r\na=rtpmap:97 AMR/8000\r\na=rtpmap:101 telephone-event/8000\r\na=sendonly\r\n" +
		"m=audio 20002 RTP/AVP 8 101\r\na=rtpmap:8 PCMA/8000\r\na=rtpmap:101 telephone-event/8000\r\na=sendonly\r\n"
	codecHead = "v=0\r\ns=-\r\nc=IN IP4 192.0.2.9\r\nt=0 0\r\n"
)

// The relay is given an answer that has every codec of the offer; the address, the ports, the direction and everything else are the server's.
func TestTheRelayIsGivenAnAnswerWithEveryCodec(t *testing.T) {
	answer := codecHead + "m=audio 30000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na=ptime:20\r\na=recvonly\r\n" + "m=audio 30002 RTP/AVP 8\r\nc=IN IP4 192.0.2.9\r\na=rtcp:30003\r\na=recvonly\r\n"
	whole, missed, err := wholeAnswer(codecOffer, answer)
	if err != nil {
		t.Fatal(err)
	}
	want := codecHead + "m=audio 30000 RTP/AVP 0 8 96 97 101\r\na=ptime:20\r\na=recvonly\r\na=rtpmap:0 PCMU/8000\r\na=rtpmap:8 PCMA/8000\r\na=rtpmap:96 AMR/8000\r\na=fmtp:96 octet-align=1\r\na=rtpmap:97 AMR/8000\r\na=rtpmap:101 telephone-event/8000\r\n" +
		"m=audio 30002 RTP/AVP 8 101\r\nc=IN IP4 192.0.2.9\r\na=rtcp:30003\r\na=recvonly\r\na=rtpmap:8 PCMA/8000\r\na=rtpmap:101 telephone-event/8000\r\n"
	if whole != want {
		t.Errorf("given\n%s\nwant\n%s", whole, want)
	}
	if len(missed) != 2 || !slices.Equal(missed[0], []string{"PCMA/8000", "AMR/8000", "AMR/8000"}) || len(missed[1]) != 0 {
		t.Errorf("not taken: %q", missed)
	}
}

func TestWhatARecordingServerTakesOfTheCodecs(t *testing.T) {
	second := "m=audio 30002 RTP/AVP 8\r\n"
	for _, x := range []struct {
		name, first string
		missed      []string
		ok          bool
	}{
		{"one of the two packings of a codec", "m=audio 30000 RTP/AVP 97\r\na=rtpmap:97 AMR/8000\r\n", []string{"PCMU/8000", "PCMA/8000"}, true},
		{"the other line endings", "m=audio 30000 RTP/AVP 0\n", []string{"PCMA/8000", "AMR/8000", "AMR/8000"}, true},
		{"only the digits", "m=audio 30000 RTP/AVP 101\r\n", nil, false},
		{"none", "m=audio 30000 RTP/AVP 18\r\n", nil, false},
		{"the number for another codec", "m=audio 30000 RTP/AVP 96\r\na=rtpmap:96 opus/48000/2\r\n", nil, false},
		{"one side is declined", "m=audio 0 RTP/AVP 0\r\n", nil, false},
		{"SRTP", "m=audio 30000 RTP/SAVP 0\r\na=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:x\r\n", nil, false},
		{"SRTP in all but the name", "m=audio 30000 RTP/AVP 0\r\na=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:x\r\n", nil, false},
		{"DTLS", "m=audio 30000 UDP/TLS/RTP/SAVP 0\r\na=fingerprint:sha-256 AA\r\n", nil, false},
		{"DTLS in all but the name", "m=audio 30000 RTP/AVP 0\r\na=fingerprint:sha-256 AA\r\n", nil, false},
		{"a transport that is none of RTP", "m=audio 30000 udptl 0\r\n", nil, false},
		{"the feedback profile", "m=audio 30000 RTP/AVPF 0\r\na=recvonly\r\n", []string{"PCMA/8000", "AMR/8000", "AMR/8000"}, true},
		{"inactive", "m=audio 30000 RTP/AVP 0\r\na=inactive\r\n", nil, false},
		{"sends only", "m=audio 30000 RTP/AVP 0\r\na=sendonly\r\n", nil, false},
		{"both ways", "m=audio 30000 RTP/AVP 0\r\na=sendrecv\r\n", []string{"PCMA/8000", "AMR/8000", "AMR/8000"}, true},
		{"another kind of media", "m=video 30000 RTP/AVP 0\r\n", nil, false},
		{"a line that is cut off", "m=audio 30000\r\n", nil, false},
	} {
		whole, missed, err := wholeAnswer(codecOffer, codecHead+x.first+second)
		if (err == nil) != x.ok || x.ok && !slices.Equal(missed[0], x.missed) {
			t.Errorf("%s: %q, %v", x.name, missed, err)
		}
		if x.ok && !strings.Contains(whole, " 0 8 96 97 101\r\n") {
			t.Errorf("%s: given\n%s", x.name, whole)
		}
	}
	// what the session says counts for a stream that says nothing itself
	first := "m=audio 30000 RTP/AVP 0\r\n"
	for head, want := range map[string]struct{ silent, says bool }{"a=inactive\r\n": {false, true}, "a=sendonly\r\n": {false, true}, "a=recvonly\r\n": {true, true}, "a=fingerprint:sha-256 AA\r\n": {false, false}} {
		_, _, err := wholeAnswer(codecOffer, codecHead+head+first+second)
		_, _, err2 := wholeAnswer(codecOffer, codecHead+head+first+"a=recvonly\r\n"+second+"a=recvonly\r\n")
		if (err == nil) != want.silent || (err2 == nil) != want.says {
			t.Errorf("%q for the session: %v, %v", head, err, err2)
		}
	}
	if _, _, err := wholeAnswer(codecOffer, codecHead+"a=inactive\r\n"+first+"a=sendrecv\r\n"+second+"a=recvonly\r\n"); err == nil {
		t.Error("a stream that the relay sends nothing to is taken for one that is recorded")
	}
	if _, _, err := wholeAnswer(codecOffer, codecHead+second); err == nil {
		t.Error("an answer with a section too few was taken")
	}
	// a video beside the audio: what is taken of it is not judged, and the relay takes no answer that declines it
	video := "m=video 20004 RTP/AVP 102 103\r\na=rtpmap:102 H264/90000\r\n"
	if whole, missed, err := wholeAnswer(codecOffer+video, codecHead+first+second+"m=video 30004 RTP/AVP 102\r\na=inactive\r\n"); err != nil || len(missed) != 2 || !strings.Contains(whole, "m=video 30004 RTP/AVP 102 103\r\n") {
		t.Errorf("%v %q\n%s", err, missed, whole)
	}
	if _, _, err := wholeAnswer(codecOffer+video, codecHead+first+second+"m=video 0 RTP/AVP 102\r\n"); err == nil {
		t.Error("an answer that the relay refuses was taken")
	}
}

// Which calls use a codec that no recording server took: asked of the relay only where it can be.
func TestTheCallsInACodecNobodyTook(t *testing.T) {
	n := newNG(t, map[string]string{"query": queryOf(1, sideOf("PCMU/8000"), sideOf("PCMA/8000"))})
	s := &Subscriber{Client: &relay.Client{Addr: n.addr}}
	from := []string{"ft", "tt"}
	missed := func(a, b string) [][]string { return [][]string{{a}, {b}} }
	ask := func(open map[string]*copyState) map[string]string {
		t.Helper()
		s.open = open
		got, err := s.Unheard(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	if got := ask(map[string]*copyState{
		"1": {callID: "whole", from: from, stands: true, missed: [][]string{nil, nil}},
		"2": {callID: "not answered yet", from: from},
	}); len(got) != 0 || len(n.requests()) != 0 {
		t.Errorf("%v, %d questions", got, len(n.requests()))
	}
	for _, x := range []struct {
		name string
		open map[string]*copyState
		want map[string]string
	}{
		{"the callee's codec was not taken", map[string]*copyState{"1": {callID: "c", from: from, stands: true, missed: missed("PCMA/8000", "PCMA/8000")}}, map[string]string{"c": "PCMA/8000"}},
		{"what was not taken is not used", map[string]*copyState{"1": {callID: "c", from: from, stands: true, missed: missed("PCMA/8000", "PCMU/8000")}}, nil},
		{"another server took it", map[string]*copyState{"1": {callID: "c", from: from, stands: true, missed: missed("PCMU/8000", "")}, "2": {callID: "c", from: from, stands: true, missed: [][]string{nil, nil}}}, nil},
		{"another server took that one, and not another", map[string]*copyState{"1": {callID: "c", from: from, stands: true, missed: missed("PCMU/8000", "")}, "2": {callID: "c", from: from, stands: true, missed: missed("PCMA/8000", "")}}, nil},
		{"two servers, neither took it", map[string]*copyState{"1": {callID: "c", from: from, stands: true, missed: missed("PCMU/8000", "")}, "2": {callID: "c", from: from, stands: true, missed: missed("PCMU/8000", "")}}, map[string]string{"c": "PCMU/8000"}},
		{"another server is being asked", map[string]*copyState{"1": {callID: "c", from: from, stands: true, missed: missed("PCMU/8000", "")}, "2": {callID: "c", from: from}}, map[string]string{"c": "PCMU/8000"}},
		{"streams that do not match", map[string]*copyState{"1": {callID: "c", from: from, stands: true, missed: [][]string{{"PCMU/8000"}}}}, nil},
	} {
		for range 20 { // the servers come in any order
			if got := ask(x.open); len(got) != len(x.want) || got["c"] != x.want["c"] {
				t.Fatalf("%s: %v", x.name, got)
			}
		}
	}
	n.set("query", queryOf(1, sideOf(""), sideOf("")))
	if got := ask(map[string]*copyState{"1": {callID: "c", from: from, stands: true, missed: missed("", "")}}); len(got) != 0 {
		t.Errorf("a call that has said nothing: %v", got)
	}
	n.set("query", refusal("Unknown call-ID"))
	if got := ask(map[string]*copyState{"1": {callID: "c", from: from, stands: true, missed: missed("PCMU/8000", "")}}); len(got) != 0 {
		t.Errorf("a call that has ended: %v", got)
	}
	n.set("query", refusal("no"))
	if _, err := s.Unheard(context.Background()); err == nil {
		t.Error("a relay that does not tell is taken for one that says all is well")
	}
}

func TestACallThatIsNotHeardIsCountedAndSaidOnce(t *testing.T) {
	var said []string
	f := &fake{}
	svc := newService(f, &[]string{})
	svc.Logf = func(format string, a ...any) { said = append(said, fmt.Sprintf(format, a...)) }
	r := req()
	r.Emergency = true
	if _, err := svc.Start(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	check := func(codecs map[string]string, err error, calls, emergency int) {
		t.Helper()
		svc.CheckHeard(context.Background(), func(context.Context) (map[string]string, error) { return codecs, err })
		for _, st := range svc.Active() {
			if (st.UnheardCodec == "PCMA/8000" || st.UnheardCodec == "PCMA/8000x") != (calls == 1) || !st.Recording {
				t.Errorf("listed as %+v", st)
			}
		}
		if st := svc.Stats(); st.Unheard != calls || st.UnheardEmergency != emergency {
			t.Errorf("%+v", st)
		}
	}
	check(nil, nil, 0, 0)
	check(map[string]string{r.CallID: "PCMA/8000\r\nx", "of nobody": "PCMU/8000"}, nil, 1, 1)
	check(map[string]string{r.CallID: "PCMA/8000"}, nil, 1, 1)
	check(nil, errors.New("the relay is silent"), 1, 1)
	if len(said) != 1 || !strings.Contains(said[0], r.CallID) || !strings.Contains(said[0], "PCMA/8000x") {
		t.Errorf("%q", said)
	}
	check(nil, nil, 0, 0)
	check(map[string]string{r.CallID: "PCMA/8000"}, nil, 1, 1)
	if err := svc.Stop(context.Background(), r.CallID); err != nil {
		t.Fatal(err)
	}
	check(map[string]string{r.CallID: "PCMA/8000"}, nil, 0, 0)
}

// A recording server that wants its media elsewhere is refused, and may then get none. The journal says so, once for a recording.
func TestARefusedReInviteOfARecordingServerIsInTheJournal(t *testing.T) {
	for _, transport := range []string{"udp", "tcp"} {
		var mu sync.Mutex
		var said []string
		logf := func(format string, a ...any) {
			mu.Lock()
			defer mu.Unlock()
			said = append(said, fmt.Sprintf(format, a...))
		}
		m, _ := fakeMedia(t)
		start := func(server string) Recording {
			d, err := NewDialer(ServiceConfig{Transport: transport, Local: "127.0.0.1:0", FromURI: "sip:siprec@x", TimeoutSeconds: 3}, m, logf)
			if err != nil {
				t.Fatal(err)
			}
			r, err := d.Start(context.Background(), server, withTags(sample()))
			if err != nil {
				t.Fatal(err)
			}
			return r
		}
		request := func(method, callID string) []byte {
			return []byte(method + " sip:siprec@x SIP/2.0\r\nVia: SIP/2.0/UDP rec;branch=z9hG4bKr\r\nFrom: <sip:rec>;tag=rectag\r\nTo: <sip:siprec>;tag=x\r\nCall-ID: " + callID + "\r\nCSeq: 1 " + method + "\r\nContent-Length: 0\r\n\r\n")
		}
		var r Recording
		var write func(b []byte)
		var id string
		var refused func() int
		if transport == "udp" {
			rec := newRecorder(t, "200")
			r = start(rec.addr)
			u := r.(*udpRecording)
			id = u.dlg.CallID
			write = func(b []byte) { _, _ = rec.pc.WriteTo(b, u.pc.LocalAddr()) }
			refused = func() int {
				rec.mu.Lock()
				defer rec.mu.Unlock()
				return strings.Count(strings.Join(rec.got, ""), "SIP/2.0 488 ")
			}
		} else {
			rec := newStreamRecorder(t, "200", nil)
			r = start(rec.addr)
			id = r.(*streamRecording).dlg.CallID
			write = func(b []byte) {
				rec.mu.Lock()
				c := rec.conns[0]
				rec.mu.Unlock()
				_, _ = c.Write(b)
			}
			refused = func() int {
				rec.mu.Lock()
				defer rec.mu.Unlock()
				return strings.Count(strings.Join(rec.got, ""), "SIP/2.0 488 ")
			}
		}
		write(request("OPTIONS", id))
		write(request("INVITE", id))
		write(request("INVITE", id))
		for end := time.Now().Add(3 * time.Second); refused() < 2 && time.Now().Before(end); {
			time.Sleep(10 * time.Millisecond)
		}
		mu.Lock()
		if refused() != 2 || len(said) != 1 || !strings.Contains(said[0], "INVITE") || !strings.Contains(said[0], r.Server()) || !strings.Contains(said[0], sample().CallID) {
			t.Errorf("%s: %d refused, said %q", transport, refused(), said)
		}
		mu.Unlock()
		_ = r.End()
	}
}

// The addresses that are checked and the ones the relay is given are of the same answer.
func TestTheWholeAnswerPassesTheSameCheck(t *testing.T) {
	answer := codecHead + "m=audio 30000 RTP/AVP 0\r\nm=audio 30002 RTP/AVP 8\r\n"
	whole, _, err := wholeAnswer(codecOffer, answer)
	if err != nil {
		t.Fatal(err)
	}
	if err := checkAnswer(codecOffer, whole, net.ParseIP("192.0.2.9")); err != nil {
		t.Error(err)
	}
	again, _, err := wholeAnswer(codecOffer, whole)
	if err != nil || !reflect.DeepEqual(sdpLines(again), sdpLines(whole)) {
		t.Errorf("%v\n%s", err, again)
	}
}
