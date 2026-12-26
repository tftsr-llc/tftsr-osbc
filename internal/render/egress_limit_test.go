// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

const limitHead = "v=0\r\no=- 1 1 IN IP4 192.0.2.7\r\ns=-\r\nc=IN IP4 192.0.2.7\r\nt=0 0\r\n"

// egressNode runs a driver over the generated script under node, with in as its JSON input, and reads its JSON output into out.
func egressNode(t *testing.T, driver string, in, out any) {
	t.Helper()
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed")
	}
	dir := t.TempDir()
	b, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	head := `var fs = require("fs"), vm = require("vm");
global.KSR = { warn: function () {}, pv: { get: function () { return null; }, seti: function () {}, sets: function () {} } };
vm.runInThisContext(fs.readFileSync(process.argv[2], "utf8"));
var input = JSON.parse(fs.readFileSync(process.argv[3], "utf8"));
`
	script := egressJS(config.Config{RTPEngine: config.RTPEngine{MediaAddresses: []string{"192.0.2.1"}}})
	for name, content := range map[string]string{"egress.js": script, "in.json": string(b), "driver.js": head + driver} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	res, err := exec.CommandContext(context.Background(), node, filepath.Join(dir, "driver.js"), filepath.Join(dir, "egress.js"), filepath.Join(dir, "in.json")).Output() //nolint:gosec // runs the generated script on test data
	if err != nil {
		t.Fatalf("%v\n%s", err, res)
	}
	if err := json.Unmarshal(res, out); err != nil {
		t.Fatalf("%v\n%.500s", err, res)
	}
}

type limitVerdict struct{ Why, Keep string }

const limitDriver = `console.log(JSON.stringify(input.map(function (c) { var r = limCheck(c.SDP, c.Kept); return { Why: r.why, Keep: r.keep }; })));`

// a video section as a browser offers it: 20 payload types with their formats and feedback, header extensions, candidates and a fingerprint
func browserVideo() string {
	var pts, lines []string
	for i := 96; i < 116; i++ {
		pts = append(pts, fmt.Sprint(i))
		lines = append(lines, fmt.Sprintf("a=rtpmap:%d H264/90000\r\na=rtcp-fb:%d goog-remb\r\na=rtcp-fb:%d transport-cc\r\na=rtcp-fb:%d ccm fir\r\na=rtcp-fb:%d nack\r\na=rtcp-fb:%d nack pli\r\n"+
			"a=fmtp:%d level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=42001f\r\n", i, i, i, i, i, i, i))
	}
	return "m=video 9 UDP/TLS/RTP/SAVPF " + strings.Join(pts, " ") + "\r\na=ice-ufrag:abcd\r\na=ice-pwd:abcdefghijklmnopqrstuvwx\r\na=fingerprint:sha-256 " + strings.Repeat("AB:", 31) + "AB\r\n" +
		strings.Repeat("a=extmap:3 http://www.ietf.org/id/draft-holmer-rmcat-transport-wide-cc-extensions-01\r\n", 8) + strings.Join(lines, "") +
		strings.Repeat("a=candidate:1 1 UDP 2130706431 2001:db8::1 50000 typ host\r\n", 6)
}

// What real equipment sends stays far inside the limits; what makes the relay write too much is refused.
func TestTheLimitsLetRealDescriptionsThroughAndStopLargeOnes(t *testing.T) {
	audio := "m=audio 40000 RTP/SAVP 0 8 9 18 101\r\na=rtpmap:101 telephone-event/8000\r\na=fmtp:101 0-15\r\na=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:" + strings.Repeat("A", 40) + "\r\n"
	room := audio + "m=video 40002 RTP/SAVP 97 98 99 126\r\nb=TIAS:4000000\r\na=rtpmap:97 H264/90000\r\na=fmtp:97 profile-level-id=428016;max-mbps=108000;max-fs=3600\r\n" +
		"a=rtpmap:98 H265/90000\r\na=rtpmap:99 H263-1998/90000\r\na=rtpmap:126 H264/90000\r\na=content:main\r\n" +
		"m=application 40004 UDP/BFCP *\r\na=floorctrl:c-s\r\nm=video 40006 RTP/SAVP 97\r\na=rtpmap:97 H264/90000\r\na=content:slides\r\nm=application 40008 RTP/SAVP 107\r\na=rtpmap:107 H224/4800\r\n"
	many := func(n int, s string) string { return limitHead + strings.Repeat(s, n) }
	repeat := func(token string, n, size int) string {
		return limitHead + "m=audio 40000 RTP/AVP" + strings.Repeat(" "+token, n) + "\r\na=rtpmap:96 foo/8000\r\na=fmtp:96 " + strings.Repeat("x", size) + "\r\n"
	}
	cases := []struct {
		Name, SDP, Kept string
		ok              bool
	}{
		{"audio", limitHead + audio, "", true},
		{"audio, video, real-time text", limitHead + audio + browserVideo() + "m=text 40004 RTP/SAVP 98 99\r\na=rtpmap:98 t140/1000\r\na=rtpmap:99 red/1000\r\na=fmtp:99 98/98/98\r\n", "", true},
		{"a room system", limitHead + room, "", true},
		{"no media", limitHead, "", true},
		{"ten sections", many(10, audio), "", true},
		{"eleven sections", many(11, audio), "", false},
		{"eleven declined sections", many(11, "m=audio 0 RTP/AVP 0\r\n"), "", false},
		{"one payload type sixty times with a long format", repeat("96", 60, 2000), "", false},
		{"the same, the number written another way", repeat("096", 60, 2000), "", false},
		{"the same, the number written with letters", repeat("96x", 60, 2000), "", false},
		{"the same, the number written over 32 bits", repeat("4294967392", 60, 2000), "", false},
		{"the format line written another way", strings.Replace(repeat("96", 60, 2000), "fmtp:96", "fmtp:096", 1), "", false},
		{"a long header extension of the session, in every section", strings.Replace(many(10, audio), "t=0 0\r\n", "t=0 0\r\na=extmap:1 "+strings.Repeat("u", 4000)+"\r\n", 1), "", false},
		{"formats of payload types that no section names", limitHead + "m=image 1 udptl t38\r\n" + strings.Repeat("a=fmtp:97 "+strings.Repeat("x", 990)+"\r\n", 48), "", false},
		{"a long media type", limitHead + "m=" + strings.Repeat("a", 17) + " 1 RTP/AVP 0\r\n", "", false},
		{"a long protocol", limitHead + "m=audio 1 " + strings.Repeat("P", 33) + " 0\r\n", "", false},
		// each section counts for what it is: the largest is not charged for every one
		{"audio, two videos, data channel, text", limitHead + audio + browserVideo() + browserVideo() + "m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n" + "m=text 40004 RTP/SAVP 98\r\na=rtpmap:98 t140/1000\r\n", "", true},
		{"a screen share added to audio and video", limitHead + audio + browserVideo() + browserVideo(), "200 2000 11000", true},
		// kept: what is written once, then the most there has been at each place
		{"small, after a description with many sections", limitHead + audio, "200" + strings.Repeat(" 2000", 11), false},
		{"small, after large ones at every place", many(9, "m=audio 1 RTP/AVP 0\r\n"), "200" + strings.Repeat(" 5500", 9), false},
		{"small, after one large one", many(9, "m=audio 1 RTP/AVP 0\r\n"), "200 6000", true},
		{"a large one, at another place than an earlier large one", limitHead + audio + "m=video 1 RTP/AVP 97\r\na=x" + strings.Repeat("x", 20000) + "\r\n", "200 30000", false},
		{"small, after a small one", limitHead + audio, "200 3000 3000 3000", true},
	}
	var got []limitVerdict
	egressNode(t, limitDriver, cases, &got)
	for i, c := range cases {
		if (got[i].Why == "") != c.ok {
			t.Errorf("%s: refused for %q, want carried=%v", c.Name, got[i].Why, c.ok)
		}
		if c.ok && !regexp.MustCompile(`^\d+( \d+)*$`).MatchString(got[i].Keep) {
			t.Errorf("%s: keeps %q", c.Name, got[i].Keep)
		}
	}
}

const limitCutDriver = `console.log(JSON.stringify(input.map(function (c) {
  var r = msgCutBody(c.Body, c.CT, c.Emergency ? c.Kept : null, c.IsAnswer);
  if (r === null) { return { Cut: -1 }; }
  return { Cut: r.cut, At: r.at, Body: r.body, FP: r.fp, Why: limCheck(r.body, c.Kept).why, Back: msgSpliceBody(limDeclinedAll(c), "application/sdp", r.at), Texts: msgPlaces(r.at) };
})));
function limDeclinedAll(c) { return c.Answer; }`

// An emergency call keeps its first audio and as many sections as the relay can be given; the others are named again, declined, in the answer to that side.
func TestAnEmergencyCallKeepsItsFirstSectionsAndTheOthersAreDeclined(t *testing.T) {
	audio, video := "m=audio 40000 RTP/AVP 0\r\n", "m=video 40002 RTP/SAVPF 97\r\na=rtpmap:97 H264/90000\r\n"
	msrp := "m=message 40004 TCP/MSRP *\r\na=path:msrp://192.0.2.7:40004/a;tcp\r\n"
	big := "m=video 40002 RTP/AVP" + strings.Repeat(" 97", 100) + "\r\na=rtpmap:97 H264/90000\r\na=fmtp:97 " + strings.Repeat("x", 900) + "\r\n"
	nine := strings.Repeat(audio, 9)
	declined := func(kind, proto string) string { return "m=" + kind + " 0 " + proto + " 0\r\nc=IN IP4 0.0.0.0\r\n" }
	type cutCase struct {
		Name, Body, CT, Kept, Answer string
		Emergency                    bool
		cut                          int
		at, texts, back              string
	}
	cases := []cutCase{
		{Name: "an ordinary call", Body: limitHead + strings.Repeat(audio, 12), cut: -1},
		{Name: "ten sections", Emergency: true, Body: limitHead + strings.Repeat(audio, 10), cut: -1},
		{Name: "twelve", Emergency: true, Body: limitHead + nine + audio + video + audio, Answer: limitHead + nine + audio, cut: 2, at: "10:v3,11:a0",
			back: limitHead + nine + audio + declined("video", "RTP/SAVPF") + declined("audio", "RTP/AVP")},
		{Name: "a large second one", Emergency: true, Body: limitHead + audio + big + video, Answer: limitHead + audio + video, cut: 1, at: "1:v0",
			back: limitHead + audio + declined("video", "RTP/AVP") + video},
		{Name: "a text stream among them", Emergency: true, Body: limitHead + strings.Repeat(audio, 11) + msrp, Answer: limitHead + nine + audio, cut: 1, at: "10:a0,11:p", texts: "11:p",
			back: limitHead + nine + audio + declined("audio", "RTP/AVP") + "m=message 0 TCP/MSRP *\r\nc=IN IP4 0.0.0.0\r\n"},
		{Name: "the first audio is behind declined ones", Emergency: true, Body: limitHead + strings.Repeat("m=audio 0 RTP/AVP 0\r\n", 11) + audio, Answer: limitHead + strings.Repeat("m=audio 0 RTP/AVP 0\r\n", 9) + audio, cut: 2, at: "9:a0,10:a0",
			back: limitHead + strings.Repeat("m=audio 0 RTP/AVP 0\r\n", 9) + strings.Repeat(declined("audio", "RTP/AVP"), 2) + audio},
		{Name: "more than can be named again", Emergency: true, Body: limitHead + strings.Repeat(audio, 65), cut: -1},
		{Name: "one audio section that is too large by itself", Emergency: true, Body: limitHead + strings.Replace(big, "m=video", "m=audio", 1), cut: -1},
		{Name: "a kind that cannot be named again stays, and the one before it goes", Emergency: true, Body: limitHead + nine + audio + "m=control 1 H323 mc\r\n", Answer: limitHead + nine, cut: 1, at: "9:a0",
			back: limitHead + nine + declined("audio", "RTP/AVP")},
	}
	// the shape of an NG911 call: the description beside a location document
	mp := func(sdp string) string {
		return "--b\r\nContent-Type: application/sdp\r\n\r\n" + sdp + "\r\n--b\r\nContent-Type: application/pidf+xml\r\n\r\n<presence/>\r\n--b--\r\n"
	}
	cases = append(cases, cutCase{Name: "twelve beside a location document", Emergency: true, CT: "multipart/mixed;boundary=b", Body: mp(limitHead + strings.Repeat(audio, 12)),
		Answer: limitHead + strings.Repeat(audio, 10), cut: 2, at: "10:a0,11:a0", back: limitHead + strings.Repeat(audio, 10) + strings.Repeat(declined("audio", "RTP/AVP"), 2)})
	for i := range cases {
		if cases[i].CT == "" {
			cases[i].CT = "application/sdp"
		}
	}
	var got []struct {
		Cut                            int
		At, Body, FP, Why, Back, Texts string
	}
	egressNode(t, limitCutDriver, cases, &got)
	for i, c := range cases {
		g := got[i]
		if g.Cut != c.cut || (c.cut >= 0 && (g.At != c.at || g.Texts != c.texts || g.Back != c.back || g.Why != "")) {
			t.Errorf("%s: got %d at %q (texts %q, then refused for %q), want %d at %q (texts %q)\nback %q\nwant %q", c.Name, g.Cut, g.At, g.Texts, g.Why, c.cut, c.at, c.texts, g.Back, c.back)
		}
	}
}

// The script has two commands that hand a body to the relay. Each one follows the check of its size; a third one would be a way round it.
func TestNoBodyReachesTheRelayWithoutTheSizeCheck(t *testing.T) {
	cfg := mustRender(t, base())["kamailio.cfg"]
	calls := regexp.MustCompile(`rtpengine_(manage|offer|answer)\([^)]*\)`).FindAllStringIndex(cfg, -1)
	if len(calls) != 3 {
		t.Fatalf("%d commands that can hand a body to the relay, want 3 (an offer, an answer and a BYE): is the new one behind route(SDP_PRECHECK)?", len(calls))
	}
	for _, c := range calls {
		text := cfg[c[0]:c[1]]
		if text == `rtpengine_manage("replace-origin ICE=remove")` { // a BYE: it deletes the session, and a BYE with an SDP is refused before
			continue
		}
		before := cfg[:c[0]]
		check := strings.LastIndex(before, "route(SDP_PRECHECK);")
		if check < 0 || strings.Contains(before[check:], "\nroute[") || !strings.Contains(before[check:], "if ($var(egress) == 0) {") {
			t.Errorf("%s does not follow route(SDP_PRECHECK)", text)
		}
	}
}

// filled is a video section that the script works out at about n times 420 bytes.
func filled(n int) string {
	return "m=video 40002 RTP/AVP" + strings.Repeat(" 97", n) + "\r\na=rtpmap:97 H264/90000\r\na=fmtp:97 " + strings.Repeat("x", 300) + "\r\n"
}

// An emergency offer is cut to less than the whole limit, so that its answer still has room. An answer that is too large all the same is not refused: its other
// sections are declined where they stand, and an audio section that is too large keeps only what the call needs. Refusing it would end the call.
func TestAnEmergencyOfferLeavesRoomAndItsAnswerIsMadeToFit(t *testing.T) {
	audio := "m=audio 40000 RTP/AVP 0\r\n"
	fat := "m=audio 40000 RTP/AVP" + strings.Repeat(" 96", 60) + " 101\r\na=rtpmap:96 foo/8000\r\na=fmtp:96 " + strings.Repeat("x", 2000) + "\r\na=rtpmap:101 telephone-event/8000\r\na=sendrecv\r\n"
	slim := "m=audio 40000 RTP/AVP 96 101\r\na=rtpmap:96 foo/8000\r\na=rtpmap:101 telephone-event/8000\r\na=sendrecv\r\n"
	noVideo := "m=video 0 RTP/AVP 97\r\nc=IN IP4 0.0.0.0\r\n"
	type c struct {
		Name, Body, CT, Kept, Answer string
		Emergency, IsAnswer          bool
		cut                          int
		body                         string
	}
	cases := []c{
		{Name: "an offer that just fits", Emergency: true, Body: limitHead + audio + filled(95), cut: 1, body: limitHead + audio},
		{Name: "the same from an ordinary call", Body: limitHead + audio + filled(95), cut: -1},
		{Name: "an offer whose audio alone is over the lower target", Emergency: true, Body: limitHead + strings.Replace(filled(95), "m=video", "m=audio", 1), cut: -1},
		{Name: "an answer within the whole limit", Emergency: true, IsAnswer: true, Kept: "200 1800 1800", Body: limitHead + audio + filled(95), cut: -1},
		{Name: "an answer with a video that is too large", Emergency: true, IsAnswer: true, Kept: "200 1800 1800", Body: limitHead + audio + filled(130), cut: 1, body: limitHead + audio + noVideo},
		{Name: "an answer with an audio that is too large by itself", Emergency: true, IsAnswer: true, Kept: "200 1800", Body: limitHead + fat, cut: 1, body: limitHead + slim},
		{Name: "an answer far larger than its offer near the limit", Emergency: true, IsAnswer: true, Kept: "200 1800 34000", Body: limitHead + fat + filled(400), cut: 2, body: limitHead + slim + noVideo},
		{Name: "an answer with more sections than the offer", Emergency: true, IsAnswer: true, Kept: "200 1800", Body: limitHead + strings.Repeat(audio, 40), cut: 39, body: limitHead + audio},
	}
	for i := range cases {
		cases[i].CT = "application/sdp"
	}
	var got []struct {
		Cut           int
		At, Body, Why string
	}
	egressNode(t, `console.log(JSON.stringify(input.map(function (c) {
  var r = msgCutBody(c.Body, c.CT, c.Emergency ? c.Kept : null, c.IsAnswer);
  if (r === null) { return { Cut: -1 }; }
  return { Cut: r.cut, At: r.at, Body: r.body, Why: limCheck(r.body, c.Kept).why };
})));`, cases, &got)
	for i, c := range cases {
		if g := got[i]; g.Cut != c.cut || (c.cut >= 0 && (g.Body != c.body || g.Why != "")) {
			t.Errorf("%s: got %d (then refused for %q), want %d\nbody %.600q\nwant %.600q", c.Name, g.Cut, g.Why, c.cut, g.Body, c.body)
		}
	}
}

// Whatever makes an answer to an emergency call too large, it is made to fit: nothing in it that the relay would write out is left as large as it came.
func TestEveryAnswerToAnEmergencyCallIsMadeToFit(t *testing.T) {
	audio := "m=audio 40000 RTP/AVP 0\r\n"
	video := func(n int) string {
		return "m=video 40002 RTP/AVP" + strings.Repeat(" 97", n) + "\r\na=rtpmap:97 H264/90000\r\na=fmtp:97 " + strings.Repeat("x", 500) + "\r\n"
	}
	message := "m=message 40004 TCP/MSRP *\r\na=path:msrp://192.0.2.7:40004/a;tcp\r\n"
	nine := strings.Repeat(audio, 9)
	type c struct {
		Name, Offer, Answer string
		lines               []string // each of them is in what the relay is given, once
	}
	cases := []c{
		{"a large declined section", limitHead + audio + video(1), limitHead + audio + strings.Replace(video(600), "m=video 40002", "m=video 0", 1), []string{"m=video 0 RTP/AVP 97\r\n"}},
		{"a repeated direction", limitHead + audio, limitHead + audio + strings.Repeat("a=sendrecv\r\n", 1200), []string{"a=sendrecv\r\n"}},
		{"a repeated codec line", limitHead + audio, limitHead + "m=audio 40000 RTP/AVP 0 0 0\r\n" + strings.Repeat("a=rtpmap:0 PCMU/8000\r\n", 900), []string{"a=rtpmap:0 PCMU/8000\r\n"}},
		{"a repeated line of the session", limitHead + audio, limitHead + strings.Repeat("t=0 0\r\n", 1500) + audio, []string{"t=0 0\r\n"}},
		{"no audio, and a long line of the session", limitHead + video(1), strings.Replace(limitHead, "t=0 0\r\n", "t=0 0\r\na=extmap:1 "+strings.Repeat("u", 25000)+"\r\n", 1) + video(600), []string{"m=video 40002 RTP/AVP 97\r\n", "a=rtpmap:97 H264/90000\r\n"}},
		{"two spaces in a media line", limitHead + audio + video(1), limitHead + audio + strings.Replace(video(600), "m=video 40002", "m=video  40002", 1), []string{"m=video 0 RTP/AVP 97\r\n"}},
		{"ten sections for the relay and a message stream", limitHead + nine + video(1), limitHead + nine + video(600) + message, []string{"m=video 0 RTP/AVP 97\r\n"}},
	}
	var got []struct{ Why, Body string }
	egressNode(t, `console.log(JSON.stringify(input.map(function (c) {
  var kept = limCheck(c.Offer, "").keep, r = msgCut(c.Answer, kept, true), body = r === null ? c.Answer : r.rest;
  return { Why: limCheck(body, kept).why, Body: body };
})));`, cases, &got)
	for i, c := range cases {
		if got[i].Why != "" {
			t.Errorf("%s: still refused: %s", c.Name, got[i].Why)
			continue
		}
		for _, l := range c.lines {
			if n := strings.Count(got[i].Body, l); n != 1 {
				t.Errorf("%s: %q %d times in %.600q", c.Name, l, n, got[i].Body)
			}
		}
	}
}

// Without the emergency section a 911 call is counted as one wherever its description is refused, and is never given the label of the paid class.
func TestAGuaranteed911CallIsCountedAsAnEmergencyCall(t *testing.T) {
	cfg := mustRender(t, base())["kamailio.cfg"]
	for _, counter := range []string{"sdp_too_large_emergency", "replay_too_large_emergency"} {
		if !regexp.MustCompile(`\$dlg_var\(g911\) == "1"\) \{\s*\$var\(sk\) = "` + counter + `";`).MatchString(cfg) {
			t.Errorf("%s does not count a guaranteed 911 call", counter)
		}
	}
	if regexp.MustCompile(`g911\)[^\n]*\{\s*[^\n]*label=osbc-emergency`).MatchString(cfg) {
		t.Error("a guaranteed 911 call is labelled as one of the paid class")
	}
}
