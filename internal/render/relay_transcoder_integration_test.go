// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package render

import (
	"strconv"
	"strings"
	"testing"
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
	replay, pid, shell := limitRelayShell(t, "-sdp")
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
