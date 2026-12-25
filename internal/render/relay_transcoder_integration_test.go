// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package render

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The relay transcodes by itself when an answer does not match its offer, so anyone whose description reaches it can ask it for an encoder
// that cannot be set up. It ended with a segmentation fault then, and every call with it (rtpengine-mr26.3.1.5-encoder-failure.patch).
// Each case here is the two messages of one call that did that; the relay must answer them as the same process and go on to the next.
func TestTheRelaySurvivesAnEncoderItCannotSetUp(t *testing.T) {
	const head = "v=0\r\no=- 1 1 IN IP4 203.0.113.7\r\ns=-\r\nc=IN IP4 203.0.113.7\r\nt=0 0\r\n"
	media := func(kind, pts string, attrs ...string) string {
		return "m=" + kind + " 40000 RTP/AVP " + pts + "\r\n" + strings.Join(append(attrs, ""), "\r\n")
	}
	pcmu := media("audio", "0", "a=rtpmap:0 PCMU/8000")
	opus := func(rtpmap string, more ...string) string {
		return media("audio", "96", append([]string{"a=rtpmap:96 " + rtpmap}, more...)...)
	}
	red := func(kind string) string { return media(kind, "102", "a=rtpmap:102 red/1000") }
	cases := []struct{ name, offer, answer string }{
		{"an offer of Opus at a rate no encoder takes", opus("opus/1000/9"), pcmu},
		{"an answer of Opus at a rate no encoder takes", pcmu, opus("opus/1000/9")},
		{"an answer of Opus with six channels", pcmu, opus("opus/48000/6")},
		{"an answer of Opus with a packet time of a quarter of an hour", pcmu, opus("opus/48000/2", "a=ptime:999999")},
		{"text answered by audio, both of redundancy only", red("text"), red("audio")},
		{"a text section of redundancy beside the audio", pcmu + red("text"), pcmu + red("audio")},
	}
	replay, pid := limitRelay(t)
	before := pid()
	for i := range 2 * len(cases) {
		c, asked := cases[i/2], i%2 == 1
		id := "encoder-" + strconv.Itoa(i)
		offer := map[string]any{"command": "offer", "call-id": id, "from-tag": "a", "replace": []string{"origin"}, "ICE": "remove", "sdp": head + c.offer}
		if asked {
			offer["flags"] = []string{"codec-transcode-opus", "codec-transcode-PCMU"}
		}
		lines := replay([]map[string]any{
			offer,
			{"command": "answer", "call-id": id, "from-tag": "a", "to-tag": "b", "replace": []string{"origin"}, "ICE": "remove", "sdp": head + c.answer},
			{"command": "delete", "call-id": id, "from-tag": "a"},
		})
		if after := pid(); after != before || len(lines) != 3 {
			t.Fatalf("%s (transcoding asked: %t): the relay was %s and is %s, %d of 3 messages were answered", c.name, asked, before, after, len(lines))
		}
	}
}

// The relay transcodes only what it was asked to (rtpengine-mr26.3.1.5-asked-transcoding.patch): a codec that the two descriptions disagree on is left as
// it is, the way a relay without transcoding leaves it, so no caller or far end can make it decode their media by what they write.
func TestTheRelayTranscodesOnlyWhatItWasAskedTo(t *testing.T) {
	const head = "v=0\r\no=- 1 1 IN IP4 203.0.113.7\r\ns=-\r\nc=IN IP4 203.0.113.7\r\nt=0 0\r\n"
	const pcmu, pcma = "m=audio 40000 RTP/AVP 0\r\n", "m=audio 40002 RTP/AVP 8\r\n"
	replay, _ := limitRelay(t, "-sdp")
	answered := func(id string, flags []string) string {
		offer := map[string]any{"command": "offer", "call-id": id, "from-tag": "a", "replace": []string{"origin"}, "sdp": head + pcmu}
		if flags != nil {
			offer["flags"] = flags
		}
		lines := replay([]map[string]any{
			offer,
			{"command": "answer", "call-id": id, "from-tag": "a", "to-tag": "b", "replace": []string{"origin"}, "sdp": head + pcma},
		})
		if len(lines) != 2 || lines[1].Err != "" {
			t.Fatalf("%s: %+v", id, lines)
		}
		_, media, _ := strings.Cut(lines[1].SDP, "m=audio ")
		media, _, _ = strings.Cut(media, "\r\n")
		_, payloads, _ := strings.Cut(media, "RTP/AVP ")
		return payloads
	}
	if got := answered("unasked", nil); got != "8" {
		t.Errorf("a PCMA answer to a PCMU offer, no transcoding asked: the offerer got payload types %q, not the answer's own 8", got)
	}
	if got := answered("asked", []string{"codec-transcode-PCMA"}); got != "0" {
		t.Errorf("transcoding to PCMA asked: the offerer got payload types %q, not its own 0", got)
	}
}

// A packet time of minutes in an answer left the G.729 packetizer without a buffer to write to, and the first media packet ended the process. It takes a
// route that asked for G.729, and media.
func TestTheRelaySurvivesMediaForAHugePacketTime(t *testing.T) {
	const head = "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\n"
	replay, pid, shell, _ := limitRelayShell(t, "-sdp")
	before := pid()
	for i, ptime := range []string{"268436", "999999", "65536"} {
		lines := replay([]map[string]any{
			{"command": "offer", "call-id": "ptime-" + ptime, "from-tag": "a", "flags": []string{"codec-transcode-G729"}, "sdp": head + "m=audio 40000 RTP/AVP 0\r\n"},
			{"command": "answer", "call-id": "ptime-" + ptime, "from-tag": "a", "to-tag": "b", "sdp": head + "m=audio 40002 RTP/AVP 18\r\na=ptime:" + ptime + "\r\n"},
		})
		if len(lines) != 2 || lines[1].Err != "" {
			t.Fatalf("ptime %s: %+v, the relay is %s", ptime, lines, pid())
		}
		_, rest, _ := strings.Cut(lines[1].SDP, "m=audio ")
		port, _, _ := strings.Cut(rest, " ")
		if _, err := strconv.Atoi(port); err != nil {
			t.Fatalf("ptime %s: no media port in %q", ptime, lines[1].SDP)
		}
		// fifty G.711 packets of 20 ms: an RTP header (sequence and timestamp counting up) and 160 bytes of sound
		shell(`for i in $(seq 10 59); do { printf '\x80\x00\x00\x'$i'\x00\x00\x'$i'\x00\x00\x00\x00\x0` + strconv.Itoa(i+1) + `'; head -c 160 /dev/zero; } | dd bs=172 iflag=fullblock status=none >/dev/udp/127.0.0.1/` + port + `; done; sleep 0.5`)
		if after := pid(); after != before {
			t.Fatalf("ptime %s: the relay was %s and is %s", ptime, before, after)
		}
	}
}

// probeCall is one call of test/mediaprobe, and probed what it saw.
type probeCall struct {
	ID      string        `json:"id"`
	Flags   []string      `json:"flags,omitempty"`
	Offer   string        `json:"offer"`
	Answer  string        `json:"answer"`
	Reoffer string        `json:"reoffer,omitempty"`
	Packets []probePacket `json:"packets,omitempty"`
}

type probePacket struct {
	From string `json:"from"`
	Hex  string `json:"hex"`
}

type probed struct {
	OfferSDP, AnswerSDP string
	Got                 []string
	Query               map[string]any
}

// mediaProbe starts a relay and gives a function that runs one call through it, both ends of it next to the relay.
func mediaProbe(t *testing.T) func(c probeCall) probed {
	t.Helper()
	_, _, _, name := limitRelayShell(t)
	dir := t.TempDir()
	if out, err := run(2*time.Minute, "../..", append(os.Environ(), "GOOS=linux", "CGO_ENABLED=0"), "go", "build", "-o", filepath.Join(dir, "mediaprobe"), "./test/mediaprobe"); err != nil {
		t.Fatalf("building mediaprobe: %v\n%s", err, out)
	}
	docker := func(args ...string) string {
		t.Helper()
		out, err := run(2*time.Minute, "", nil, "docker", args...)
		if err != nil {
			t.Fatalf("docker %s: %v\n%s", strings.Join(args, " "), err, out)
		}
		return out
	}
	docker("cp", filepath.Join(dir, "mediaprobe"), name+":/usr/local/bin/mediaprobe")
	return func(c probeCall) probed {
		t.Helper()
		data, err := json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "call.json"), data, 0o600); err != nil {
			t.Fatal(err)
		}
		docker("cp", filepath.Join(dir, "call.json"), name+":/tmp/call.json")
		var res probed
		out := docker("exec", name, "mediaprobe", "127.0.0.1:22222", "/tmp/call.json")
		if _, line, found := strings.Cut(out, `{"offerSDP"`); !found {
			t.Fatalf("%s: %s", c.ID, out)
		} else if err := json.Unmarshal([]byte(`{"offerSDP"`+line), &res); err != nil {
			t.Fatalf("%s: %v: %s", c.ID, err, out)
		}
		return res
	}
}

// generators is what of the call's media the relay itself makes (a T.38 gateway, an audio player, a tone), from its own account of the call.
func generators(v any) int {
	n := 0
	switch x := v.(type) {
	case map[string]any:
		for _, e := range x {
			n += generators(e)
		}
	case []any:
		for _, e := range x {
			n += generators(e)
		}
	case string:
		if x == "generator/sink" || x == "audio player" {
			n++
		}
	}
	return n
}

const probeHead = "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\n"

// Two descriptions were enough to make the relay set up a T.38 fax gateway, with its coders and its DSP, on calls the SBC never asked it for
// (rtpengine-mr26.3.1.5-asked-transcoding.patch): T.38 on one side and audio on the other.
func TestTheRelayMakesNoFaxGatewayByItself(t *testing.T) {
	const (
		audio = "m=audio {A} RTP/AVP 0\r\n"
		image = "m=image {A} udptl t38\r\n"
		udptl = "m=audio {A} udptl t38\r\n"
	)
	cases := []struct{ id, offer, answer string }{
		{"image-audio", image, audio},
		{"audio-image", audio, image},
		{"audioudptl-audio", udptl, audio},
		{"audio-audioudptl", audio, udptl},
		{"mixed-offer", audio + udptl, audio + audio},
		{"mixed-answer", audio + audio, audio + udptl},
		{"mixed-image", audio + image, audio + audio},
	}
	probe := mediaProbe(t)
	for _, c := range cases {
		res := probe(probeCall{ID: c.id, Offer: probeHead + c.offer, Answer: probeHead + strings.ReplaceAll(c.answer, "{A}", "{B}")})
		if n := generators(res.Query); n != 0 {
			t.Errorf("%s: the relay set up %d generators of its own", c.id, n)
		}
	}
}

// Fax over T.38 between two ends that both speak it crosses the relay as it is, as on a relay without transcoding.
func TestTheRelayPassesT38Through(t *testing.T) {
	udptl := "0001" + "06" + "c0" + "01" + "8000" + "0000"
	res := mediaProbe(t)(probeCall{
		ID: "t38", Offer: probeHead + "m=image {A} udptl t38\r\n", Answer: probeHead + "m=image {B} udptl t38\r\n",
		Packets: []probePacket{{"a", udptl}, {"b", udptl}},
	})
	if len(res.Got) != 2 || res.Got[0] != udptl || res.Got[1] != udptl || generators(res.Query) != 0 {
		t.Errorf("sent %s from each end, received %q, %d generators", udptl, res.Got, generators(res.Query))
	}
}

// rtpPacket is one packet of the source 0x11223344 with a sequence number of its own.
func rtpPacket(pt, seq int, ts uint32, payload string) string {
	head := []byte{0x80, byte(pt)}                          //nolint:gosec // a payload type of this file
	head = binary.BigEndian.AppendUint16(head, uint16(seq)) //nolint:gosec // a small number of this file
	head = binary.BigEndian.AppendUint32(head, ts)
	head = binary.BigEndian.AppendUint32(head, 0x11223344)
	return hex.EncodeToString(head) + payload
}

// DTMF events (RFC 4733) and comfort noise cross the relay when the other end does not list them, as on a relay without transcoding: a digit that is
// lost is a menu that cannot be used.
func TestTheRelayForwardsEventsTheOtherEndDoesNotList(t *testing.T) {
	const (
		te8    = "a=rtpmap:101 telephone-event/8000\r\n"
		offer  = "m=audio {A} RTP/AVP 0 101 13\r\n" + te8
		event  = "05" + "0a" + "00a0"
		noise  = "40"
		sound  = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
		opusTE = "a=rtpmap:96 opus/48000/2\r\na=rtpmap:101 telephone-event/48000\r\n"
	)
	cases := []struct {
		id, offer, answer string
		primary           int
		reoffer           string // from B, still unanswered when A's packets arrive
	}{
		{"same-codec", offer, "m=audio {B} RTP/AVP 0\r\n", 0, ""},
		{"other-codec", offer, "m=audio {B} RTP/AVP 8\r\n", 0, ""},
		{"other-event-rate", "m=audio {A} RTP/AVP 96 101\r\n" + opusTE, "m=audio {B} RTP/AVP 96 101\r\na=rtpmap:96 opus/48000/2\r\n" + te8, 96, ""},
		// a re-offer without them: what A sends before the answer to it must still arrive
		{"reoffer-without-events", offer, "m=audio {B} RTP/AVP 0 101 13\r\n" + te8, 0, "m=audio {B} RTP/AVP 0\r\n"},
		{"reoffer-other-codec", offer, "m=audio {B} RTP/AVP 0 101 13\r\n" + te8, 0, "m=audio {B} RTP/AVP 8\r\n"},
	}
	probe := mediaProbe(t)
	// A flag for the events alone does not ask for transcoding. The relay then lists them to B (payload type 96) and A has none of them: B's digits still
	// have to reach A.
	p := rtpPacket(96, 1, 1000, event)
	res := probe(probeCall{ID: "events-only-flag", Flags: []string{"codec-transcode-telephone-event"}, Offer: probeHead + "m=audio {A} RTP/AVP 0\r\n",
		Answer: probeHead + "m=audio {B} RTP/AVP 0 96\r\na=rtpmap:96 telephone-event/8000\r\n", Packets: []probePacket{{"b", p}}})
	if len(res.Got) != 1 || res.Got[0] != p {
		t.Errorf("events the other end has not listed: sent %s, it received %q", p, res.Got)
	}
	for _, c := range cases {
		pts := []int{c.primary, 101, 101, 13, c.primary}
		payloads := []string{sound, event, "058a0140", noise, sound}
		var sent []probePacket
		var want []string
		for i, pt := range pts {
			p := rtpPacket(pt, 100+i, uint32(1000+160*i), payloads[i])
			sent, want = append(sent, probePacket{"a", p}), append(want, p)
		}
		call := probeCall{ID: c.id, Offer: probeHead + c.offer, Answer: probeHead + c.answer, Packets: sent}
		if c.reoffer != "" {
			call.Reoffer = probeHead + c.reoffer
		}
		res := probe(call)
		if fmt.Sprint(res.Got) != fmt.Sprint(want) {
			t.Errorf("%s: of the payload types %v sent, the other end received\n%q\nnot\n%q", c.id, pts, res.Got, want)
		}
	}
}

// A packet time that no audio has is dropped where the description is read: what is sized from it later (the audio player multiplies it in 32 bits) never
// sees it. One that audio has is passed on.
func TestTheRelayTakesNoHugePacketTimeFromADescription(t *testing.T) {
	probe := mediaProbe(t)
	for _, ptime := range []string{"30", "200", "201", "999999", "-1"} {
		media := func(end string) string {
			return probeHead + "m=audio {" + end + "} RTP/AVP 0\r\na=ptime:" + ptime + "\r\n"
		}
		res := probe(probeCall{ID: "ptime" + ptime, Offer: media("A"), Answer: media("B")})
		passed := ptime == "30" || ptime == "200"
		for _, sdp := range []string{res.OfferSDP, res.AnswerSDP} {
			if strings.Contains(sdp, "a=ptime:"+ptime+"\r\n") != passed {
				t.Errorf("ptime %s: passed on should be %t: %q", ptime, passed, sdp)
			}
		}
	}
}
