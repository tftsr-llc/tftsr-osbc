// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package render

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/testimage"
)

// The relay's string and datagram limits, which nothing it answers may pass.
const (
	relayString   = 99999
	relayDatagram = 65507
)

// limitStep is one message of a call: what the relay is asked, and the estimate the script made of the answer (0: the message was refused, and is not sent).
type limitStep struct {
	Call  int
	Cmd   map[string]any
	SDP   string
	Est   int
	N     int
	Extra string
}

// limitVerdictDriver decides the messages of each call in order, as the script does: what was accepted before counts.
const limitVerdictDriver = `
var kept = {};
console.log(JSON.stringify(input.map(function (c) {
  var r = limCheck(Buffer.from(c.SDP, "utf8").toString("latin1"), kept[c.Call] || "");
  if (r.why !== "") { return { Est: 0, N: 0 }; }
  kept[c.Call] = r.keep;
  var k = limKept(r.keep);
  return { Est: limSize(k), N: k.costs.length };
})));`

// fuzzSDP is a description that looks valid, of the size and the repetitions that the limits just let through, or do not.
func fuzzSDP(r *rand.Rand, ip string) string {
	fam := "IP4"
	if strings.Contains(ip, ":") {
		fam = "IP6"
	}
	pick := func(s ...string) string { return s[r.Intn(len(s))] }
	some := func(p float64, s string) string {
		if r.Float64() < p {
			return s
		}
		return ""
	}
	text := func(most int) string { return strings.Repeat("x", 1+r.Intn(most)) }
	long := []int{20, 200, 1500}[r.Intn(3)]
	eol := pick("\r\n", "\r\n", "\r\n", "\n")
	hash := func() string {
		if r.Intn(2) == 0 {
			return "a=fingerprint:sha-256 " + strings.Repeat("AB:", 31) + "AB\n"
		}
		return "a=fingerprint:sha-512 " + strings.Repeat("AB:", 63) + "AB\n"
	}
	suites := []struct {
		name string
		key  int
	}{{"AEAD_AES_256_GCM", 44}, {"AEAD_AES_128_GCM", 28}, {"AES_256_CM_HMAC_SHA1_80", 46}, {"AES_256_CM_HMAC_SHA1_32", 46}, {"AES_192_CM_HMAC_SHA1_80", 38},
		{"AES_CM_128_HMAC_SHA1_80", 30}, {"AES_CM_128_HMAC_SHA1_32", 30}, {"F8_128_HMAC_SHA1_80", 30}, {"NULL_HMAC_SHA1_80", 30}}
	crypto := func() string {
		out := ""
		for i := r.Intn(len(suites) + 1); i > 0; i-- {
			s := suites[r.Intn(len(suites))]
			out += fmt.Sprintf("a=crypto:%d %s inline:%s%s\n", i, s.name, base64.StdEncoding.EncodeToString(make([]byte, s.key)), some(0.3, "|2^31|1:4"))
		}
		return out
	}
	attr := func() string {
		return pick("a=x"+text(long)+"\n", "a=label:"+text(long)+"\n", "a=mid:"+strconv.Itoa(r.Intn(6))+"\n", "a=mid:"+text(long)+"\n", "a=ptime:20\n", "a=maxptime:40\n", "a=rtcp-mux\n", "a=rtcp-rsize\n",
			"a=extmap:"+strconv.Itoa(1+r.Intn(14))+" urn:"+text(long)+"\n", "a=ice-ufrag:"+text(long)+"\n", "a=ice-pwd:abcdefghijklmnopqrstuvwx"+text(long)+"\n", "a=ice-options:trickle\n", "a=sendrecv\n", "a=inactive\n", "a=setup:actpass\n", "a=tls-id:"+text(long)+"\n",
			"a=group:BUNDLE 0 1 2 "+text(long)+"\n", "i="+text(long)+"\n", "b=AS:"+strconv.Itoa(r.Intn(1<<30))+"\n", "b=TIAS:9000000\n", "b=RR:9\n", "b=RS:9\n", "k=clear:"+text(long)+"\n", "a=rtcp:9 IN IP4 0.0.0.0\n", "a=ssrc:"+strconv.Itoa(r.Int())+" cname:"+text(long)+"\n", "a=msid:"+text(long)+"\n",
			"a=T38MaxBitRate:14400\n", "a=rtcp-xr:"+text(long)+"\n", "a=end-of-candidates\n", "a=candidate:1 1 UDP 2130706431 2001:db8:1234:5678:9abc:def0:1234:5678 50000 typ host\n", hash(), crypto(),
			" m=audio 1 RTP/AVP 0\n", "a=y\rm=audio 1 RTP/AVP 0\n", "a=y\vm=audio 1 RTP/AVP 0\n", "a=rtcp-fb:* "+text(long)+"\n")
	}
	var b strings.Builder
	fmt.Fprintf(&b, "v=0\no=- %d 1 IN %s %s\ns=%s\nc=IN %s %s\nt=0 0\n", r.Int(), fam, ip, some(0.5, "-")+some(0.1, text(long)), fam, ip)
	for i := r.Intn(5); i > 0; i-- {
		b.WriteString(attr())
	}
	codecs := []string{"PCMU/8000", "opus/48000/2", "EVS/16000", "AMR-WB/16000/1", "AMR/8000", "H264/90000", "telephone-event/8000", "t140/1000", "foo/8000", "x" + text(long) + "/8000", "red/1000", "ilbc/8000", "G7221/16000"}
	n := 1 + r.Intn(3)
	if r.Intn(3) == 0 {
		n = 1 + r.Intn(12)
	}
	for ; n > 0; n-- {
		most := []int{2, 8, 40, 130}[r.Intn(4)]
		pool := 1 + r.Intn(20)
		base := pick("0", "96")
		first, _ := strconv.Atoi(base)
		var pts []string
		for i := 1 + r.Intn(most); i > 0; i-- {
			p := first + r.Intn(pool)
			switch r.Intn(40) {
			case 0:
				pts = append(pts, "0"+strconv.Itoa(p))
			case 1:
				pts = append(pts, strconv.Itoa(p)+"x")
			case 2:
				pts = append(pts, strconv.Itoa(1<<32+p))
			case 3:
				pts = append(pts, "\t"+strconv.Itoa(p))
			case 4:
				pts = append(pts, "", strconv.Itoa(p))
			default:
				pts = append(pts, strconv.Itoa(p))
			}
		}
		fmt.Fprintf(&b, "m=%s %d %s %s\n", pick("audio", "audio", "audio", "video", "text", "application", "image", "sixteenletters16"), []int{40000, 40000, 40000, 40000, 9, 0}[r.Intn(6)],
			pick("RTP/AVP", "RTP/AVP", "RTP/SAVP", "RTP/SAVP", "RTP/AVPF", "RTP/SAVPF", "UDP/TLS/RTP/SAVPF", "UDP/TLS/RTP/SAVP", "udptl", "UDP/BFCP", "UDP/DTLS/SCTP"), strings.Join(pts, " "))
		for p := first; p < first+pool; p++ {
			odd := some(0.03, "0")
			if r.Intn(4) > 0 {
				fmt.Fprintf(&b, "a=rtpmap:%s%d %s\n", odd, p, codecs[r.Intn(len(codecs))])
			}
			if r.Intn(3) == 0 {
				fmt.Fprintf(&b, "a=fmtp:%s%d %s\n", odd, p, pick(text(long), text(long), "mode-set=0,2,4,7;octet-align=1", "useinbandfec=1;stereo=1", "br=5.9-24.4;bw=nb-swb;max-red=0", "annexb=no"))
			}
			if r.Intn(8) == 0 {
				fmt.Fprintf(&b, "a=rtcp-fb:%s%d %s\n", odd, p, pick("nack", "nack pli", text(long)))
			}
		}
		for i := r.Intn(8); i > 0; i-- {
			b.WriteString(attr())
		}
	}
	return strings.ReplaceAll(b.String(), "\n", eol)
}

// fuzzCalls makes the messages of n calls: an offer, its answer, later offers of either side with their answers (the relay keeps the sections of the earlier
// ones), under the flags of a trunk with and without media security, with a codec list, and with the two sides in two families.
func fuzzCalls(r *rand.Rand, n int) []limitStep {
	var steps []limitStep
	kinds := []map[string]any{
		{},
		{"transport-protocol": "RTP/AVP"},
		{"transport-protocol": "RTP/SAVP", "DTLS": "off", "SDES": []string{"only-AES_CM_128_HMAC_SHA1_80"}},
		{"address-family": "IP6"},
		{"transport-protocol": "RTP/SAVP", "DTLS": "off", "SDES": []string{"only-AES_CM_128_HMAC_SHA1_80"}, "address-family": "IP6"},
		{"flags": []string{"codec-strip-all", "codec-except-pcmu", "codec-except-opus", "codec-except-foo", "codec-except-telephone-event"}},
	}
	for call := 0; call < n; call++ {
		id, tags, ips := fmt.Sprintf("fuzz-%d", call), [2]string{"a", "b"}, [2]string{"203.0.113.7", "203.0.113.8"}
		if r.Intn(10) == 0 { // the longest names the script lets through
			tags = [2]string{strings.Repeat("a", 1000), strings.Repeat("b", 1000)}
		}
		if r.Intn(4) == 0 {
			ips[1] = "2001:db8:1111:2222:3333:4444:5555:6666"
		}
		flags := kinds[r.Intn(len(kinds))]
		from := 0
		for turn := 1 + r.Intn(3); turn > 0; turn-- {
			offer := fuzzSDP(r, ips[from])
			for i, sdp := range []string{offer, fuzzSDP(r, ips[1-from])} {
				cmd := map[string]any{"command": "offer", "call-id": id, "from-tag": tags[from], "replace": []string{"origin"}, "ICE": "remove", "sdp": sdp}
				if i == 1 {
					cmd["command"] = "answer"
				}
				if i == 1 || turn < 3 {
					cmd["to-tag"] = tags[1-from]
				}
				for k, v := range flags {
					cmd[k] = v
				}
				steps = append(steps, limitStep{Call: call, Cmd: cmd, SDP: sdp})
			}
			from = r.Intn(2)
		}
		steps = append(steps,
			limitStep{Call: call, Extra: "subscribe", Cmd: map[string]any{"command": "subscribe request", "call-id": id, "from-tags": []string{tags[0], tags[1]}}},
			limitStep{Call: call, Extra: "delete", Cmd: map[string]any{"command": "delete", "call-id": id, "from-tag": tags[0]}})
	}
	return steps
}

// limitRelay is the relay of the image alone, over TCP, where an answer of any size can be read; it returns a function that replays commands and gives a line for each.
func limitRelay(t *testing.T, replayFlags ...string) (replay func(cmds []map[string]any) []ngLine, pid func() string) {
	t.Helper()
	replay, pid, _, _ = limitRelayShell(t, replayFlags...)
	return replay, pid
}

// limitRelayShell also gives a shell in the relay's container, for a test that sends media to it, and the container's name.
func limitRelayShell(t *testing.T, replayFlags ...string) (replay func(cmds []map[string]any) []ngLine, pid func() string, shell func(script string), name string) {
	t.Helper()
	image := testimage.Need(t)
	docker := func(args ...string) string {
		t.Helper()
		out, err := run(9*time.Minute, "", nil, "docker", args...)
		if err != nil {
			t.Fatalf("docker %s: %v\n%s", strings.Join(args, " "), err, out)
		}
		return out
	}
	name = fmt.Sprintf("osbc-sdplimit-test-%d", time.Now().UnixNano())
	docker("run", "-d", "--rm", "--name", name, "--cpus", "3", "--sysctl", "net.ipv6.conf.all.disable_ipv6=0", image, "sleep", "1200")
	t.Cleanup(func() { _, _ = run(30*time.Second, "", nil, "docker", "rm", "-f", name) })
	dir := t.TempDir()
	if out, err := run(2*time.Minute, "../..", append(os.Environ(), "GOOS=linux", "CGO_ENABLED=0"), "go", "build", "-o", filepath.Join(dir, "ngreplay"), "./test/ngreplay"); err != nil {
		t.Fatalf("building ngreplay: %v\n%s", err, out)
	}
	docker("cp", filepath.Join(dir, "ngreplay"), name+":/usr/local/bin/ngreplay")
	docker("exec", "-d", name, "sh", "-c", "echo $$ >/tmp/relay.pid; exec rtpengine --foreground --log-stderr --log-level=4 --table=-1 --interface=127.0.0.1 --interface=::1 "+
		"--listen-tcp-ng=127.0.0.1:22222 --num-threads=3 --delete-delay=0 >/tmp/relay.log 2>&1")
	docker("exec", name, "sh", "-c", "for i in $(seq 100); do grep -q ':56CE ' /proc/net/tcp && exit 0; sleep 0.1; done; cat /tmp/relay.log; exit 1")
	pid = func() string {
		return strings.TrimSpace(docker("exec", name, "sh", "-c", "p=$(cat /tmp/relay.pid); kill -0 $p 2>/dev/null && echo $p || { tail -5 /tmp/relay.log | cut -c1-300; echo dead; }"))
	}
	batch := 0
	return func(cmds []map[string]any) []ngLine {
		t.Helper()
		batch++
		file := filepath.Join(dir, fmt.Sprintf("in%d.jsonl", batch))
		f, err := os.Create(file) //nolint:gosec // a file of this test
		if err != nil {
			t.Fatal(err)
		}
		enc := json.NewEncoder(f)
		for _, c := range cmds {
			if err := enc.Encode(c); err != nil {
				t.Fatal(err)
			}
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
		docker("cp", file, name+":/tmp/in.jsonl")
		out, _ := run(9*time.Minute, "", nil, "docker", append(append([]string{"exec", name, "ngreplay"}, replayFlags...), "127.0.0.1:22222", "/tmp/in.jsonl")...)
		var lines []ngLine
		sc := bufio.NewScanner(strings.NewReader(out))
		sc.Buffer(nil, 1<<20)
		for sc.Scan() {
			var l ngLine
			if json.Unmarshal(sc.Bytes(), &l) == nil {
				lines = append(lines, l)
			}
		}
		return lines
	}, pid, func(script string) { docker("exec", name, "bash", "-c", script) }, name
}

type ngLine struct {
	N, Bytes, Answer, Sections int
	Err, SDP                   string // SDP only with limitRelay(t, "-sdp")
}

// Whatever the limits let through, the real relay answers it: as the same process, with a description no larger than the script worked out, in an answer that
// fits in a datagram; a recording of the call (both sides in one description) is no larger than one string, and the end of the call is answered too.
// OSBC_IT_FUZZ_SEED and OSBC_IT_FUZZ_CALLS choose another run.
func TestTheRelayCarriesWhateverTheLimitsLetThrough(t *testing.T) {
	seed, calls := int64(1), 3000
	if v, err := strconv.ParseInt(os.Getenv("OSBC_IT_FUZZ_SEED"), 10, 64); err == nil {
		seed = v
	}
	if v, err := strconv.Atoi(os.Getenv("OSBC_IT_FUZZ_CALLS")); err == nil {
		calls = v
	}
	steps := fuzzCalls(rand.New(rand.NewSource(seed)), calls) //nolint:gosec // a repeatable test, no secret
	var in []map[string]any
	var at []int
	for i, s := range steps {
		if s.Extra == "" {
			in, at = append(in, map[string]any{"Call": s.Call, "SDP": s.SDP}), append(at, i)
		}
	}
	var verdicts []struct{ Est, N int }
	egressNode(t, limitVerdictDriver, in, &verdicts)
	refused, last := 0, map[int]limitStep{}
	for k, v := range verdicts {
		steps[at[k]].Est, steps[at[k]].N = v.Est, v.N
		if v.Est == 0 {
			refused++
		}
	}
	replay, pid := limitRelay(t)
	before := pid()
	var cmds []map[string]any
	var sent []limitStep
	for _, s := range steps {
		if s.Est > 0 {
			last[s.Call] = s
		}
		if s.Extra != "" {
			s.Est, s.N = last[s.Call].Est, last[s.Call].N
		}
		if s.Est > 0 {
			cmds, sent = append(cmds, s.Cmd), append(sent, s)
		}
	}
	lines := replay(cmds)
	if after := pid(); after != before || len(lines) != len(sent) {
		show := ""
		if len(lines) < len(sent) {
			b, _ := json.Marshal(sent[len(lines)].Cmd)
			show = fmt.Sprintf("; the message it did not answer (estimate %d): %.3000s", sent[len(lines)].Est, b)
		}
		t.Fatalf("seed %d: the relay was %s and is %s, %d of %d messages were answered%s", seed, before, after, len(lines), len(sent), show)
	}
	top := map[string]ngLine{}
	answered, closest := 0, 0.0
	for i, l := range lines {
		s := sent[i]
		kind := s.Cmd["command"].(string) //nolint:forcetypeassert // written above
		if l.Err == "" {
			answered++
		}
		if l.Answer > top[kind].Answer {
			top[kind] = l
		}
		most := s.Est
		if s.Extra == "subscribe" {
			most = 2 * s.Est
		}
		if s.Extra != "delete" && l.Err == "" {
			closest = max(closest, float64(l.Bytes)/float64(most))
			if l.Bytes > most || l.Bytes > relayString || (s.Extra == "" && l.Sections > s.N) {
				b, _ := json.Marshal(s.Cmd)
				t.Errorf("seed %d, call %d, %s: %d bytes and %d sections, worked out: %d bytes and %d sections: %.1500s", seed, s.Call, kind, l.Bytes, l.Sections, most, s.N, b)
			}
		}
		if s.Extra != "subscribe" && l.Answer > relayDatagram { // the recording client asks over TCP
			t.Errorf("seed %d, call %d, %s: an answer of %d bytes does not fit in a datagram", seed, s.Call, kind, l.Answer)
		}
		if t.Failed() && i > 0 && testing.Verbose() {
			break
		}
	}
	t.Logf("seed %d: %d messages of %d calls, %d refused by the limits, %d sent, %d answered with a result; the largest answers: %+v; at most %.0f%% of what was worked out", seed, len(in), calls, refused, len(sent), answered, top, closest*100)
	if answered < len(sent)/2 || refused == 0 {
		t.Errorf("the run proves little: %d of %d answered with a result, %d refused by the limits", answered, len(sent), refused)
	}
}

// The largest calls of each kind that the limits let through, by hand: what the relay answers to the offer, the answer, a recording and the end of the call.
// The names are the longest that the script accepts, and the addresses are IPv6 on both sides.
func TestTheLargestCallsOfEachKindFitInTheRelaysAnswers(t *testing.T) {
	const ip = "2001:db8:1111:2222:3333:4444:5555:6666"
	head := "v=0\r\no=- 1 1 IN IP6 " + ip + "\r\ns=-\r\nc=IN IP6 " + ip + "\r\nt=0 0\r\n"
	key := func(n int) string { return base64.StdEncoding.EncodeToString(make([]byte, n)) }
	fp := "a=fingerprint:sha-512 " + strings.Repeat("AB:", 63) + "AB\r\na=setup:actpass\r\n"
	cand := "a=ice-ufrag:abcdefgh\r\na=ice-pwd:abcdefghijklmnopqrstuvwx\r\n"
	for i := 1; i <= 6; i++ {
		cand += fmt.Sprintf("a=candidate:%d 1 UDP 2130706431 %s 5000%d typ host\r\n", i, ip, i)
	}
	keys := ""
	for i, n := range []string{"AEAD_AES_256_GCM", "AES_256_CM_HMAC_SHA1_80", "AES_192_CM_HMAC_SHA1_80", "AES_CM_128_HMAC_SHA1_80", "AES_CM_128_HMAC_SHA1_32"} {
		keys += fmt.Sprintf("a=crypto:%d %s inline:%s\r\n", i+1, n, key([]int{44, 46, 38, 30, 30}[i]))
	}
	var pts, maps string
	for i := 96; i < 121; i++ {
		pts += fmt.Sprintf(" %d", i)
		maps += fmt.Sprintf("a=rtpmap:%d H264/90000\r\na=fmtp:%d profile-level-id=42001f;packetization-mode=1\r\n", i, i)
	}
	secure := map[string]any{"transport-protocol": "RTP/SAVP", "DTLS": "off", "SDES": []string{"only-AES_CM_128_HMAC_SHA1_80"}}
	kinds := []struct {
		name, sdp string
		flags     map[string]any
	}{
		{"plain RTP, bare sections", head + strings.Repeat("m=audio 40000 RTP/AVP 0\r\n", 10), nil},
		{"SRTP, bare sections, every key suite", head + strings.Repeat("m=audio 40000 RTP/SAVP 0\r\n", 10), nil},
		{"SRTP asked for by the trunk, one suite", head + strings.Repeat("m=audio 40000 RTP/AVP 0\r\n", 10), secure},
		{"SDES keys, fingerprint and candidates", head + strings.Repeat("m=audio 40000 RTP/SAVPF 0 8 101\r\na=rtcp-mux\r\n"+keys+fp+cand, 10), nil},
		{"DTLS, bare sections", head + strings.Repeat("m=audio 40000 UDP/TLS/RTP/SAVPF 0\r\n"+fp, 10), nil},
		{"video with 25 formats", head + strings.Repeat("m=video 40000 RTP/SAVPF"+pts+"\r\n"+maps, 6), nil},
		{"one section with EVS 128 times", head + "m=audio 40000 RTP/AVP" + strings.Repeat(" 96", 128) + "\r\na=rtpmap:96 EVS/16000\r\na=fmtp:96 br=5.9-24.4;bw=nb-swb;max-red=0\r\n", nil},
		{"a long header extension of the session", head + "a=extmap:1 " + strings.Repeat("u", 2700) + "\r\n" + strings.Repeat("m=audio 40000 RTP/SAVP 0\r\n", 10), nil},
		{"declined sections", head + "m=audio 40000 RTP/SAVP 0\r\n" + strings.Repeat("m=audio 0 RTP/SAVP 0\r\n", 9), nil},
	}
	a, b := strings.Repeat("a", 1024), strings.Repeat("b", 1024)
	var in, cmds []map[string]any
	for i, k := range kinds {
		in = append(in, map[string]any{"Call": i, "SDP": k.sdp})
		id := strings.Repeat("c", 1000) + strconv.Itoa(i)
		for _, c := range []map[string]any{{"command": "offer", "from-tag": a, "sdp": k.sdp}, {"command": "answer", "from-tag": a, "to-tag": b, "sdp": k.sdp}, {"command": "subscribe request", "from-tags": []string{a, b}}, {"command": "delete", "from-tag": a}} {
			c["call-id"] = id
			if c["sdp"] != nil {
				c["replace"], c["ICE"], c["address-family"] = []string{"origin"}, "remove", "IP6"
				for f, v := range k.flags {
					c[f] = v
				}
			}
			cmds = append(cmds, c)
		}
	}
	var verdicts []struct{ Est, N int }
	egressNode(t, limitVerdictDriver, in, &verdicts)
	replay, pid := limitRelay(t)
	before := pid()
	lines := replay(cmds)
	if after := pid(); after != before || len(lines) != len(cmds) {
		t.Fatalf("the relay was %s and is %s, %d of %d messages were answered", before, after, len(lines), len(cmds))
	}
	for i, k := range kinds {
		l := lines[4*i : 4*i+4]
		t.Logf("%-42s in %5d, worked out %5d: offer %5d, answer %5d, recording %5d %s, end of the call %5d", k.name, len(k.sdp), verdicts[i].Est, l[0].Bytes, l[1].Bytes, l[2].Bytes, l[2].Err, l[3].Answer)
		if verdicts[i].Est == 0 {
			t.Errorf("%s: refused by the limits, so it is not the largest that they let through", k.name)
		}
		if max(l[0].Bytes, l[1].Bytes) > verdicts[i].Est || l[2].Bytes > relayString || max(l[0].Answer, l[1].Answer, l[3].Answer) > relayDatagram {
			t.Errorf("%s: over a limit", k.name)
		}
	}
}

// What the relay takes for a media line, a script that counts otherwise would let past: for every odd spelling, the relay finds no more sections than the
// script does (or refuses the description, which harms nobody).
func TestTheScriptCountsAtLeastTheSectionsTheRelayFinds(t *testing.T) {
	line := "m=audio 40000 RTP/AVP 0"
	bodies := map[string]string{}
	for name, s := range map[string]string{
		"crlf": "\r\n" + line, "lf": "\n" + line, "cr": "\r" + line, "cr cr lf": "\r\r\n" + line, "lf cr": "\n\r" + line, "nel": "\u0085" + line, "ls": "\u2028" + line, "vt": "\v" + line, "ff": "\f" + line,
		"space before": "\r\n " + line, "tab before": "\r\n\t" + line, "folded": "\r\n \r\n" + line, "space before the equals sign": "\r\nm =audio 40000 RTP/AVP 0", "space after it": "\r\nm= audio 40000 RTP/AVP 0",
		"upper case": "\r\nM=audio 40000 RTP/AVP 0", "upper case type": "\r\nm=AUDIO 40000 RTP/AVP 0", "tabs": "\r\nm=audio\t40000\tRTP/AVP\t0", "two spaces": "\r\nm=audio  40000  RTP/AVP  0", "a blank line": "\r\n\r\n" + line,
		"a second session": "\r\nv=0\r\no=- 2 2 IN IP4 203.0.113.9\r\ns=-\r\nc=IN IP4 203.0.113.9\r\nt=0 0\r\n" + line, "a dot": "\r\n.\r\n" + line, "a port range": "\r\nm=audio 40000/4 RTP/AVP 0", "no format": "\r\nm=audio 40000 RTP/AVP", "a byte order mark": "\r\n\ufeff" + line,
	} {
		bodies[name] = limitHead + line + strings.Repeat(s, 4) + "\r\n"
	}
	var names []string
	var in []map[string]any
	var cmds []map[string]any
	for name, b := range bodies {
		names = append(names, name)
		in = append(in, map[string]any{"Call": len(names), "SDP": b})
		cmds = append(cmds, map[string]any{"command": "offer", "call-id": "spelling-" + strconv.Itoa(len(names)), "from-tag": "a", "replace": []string{"origin"}, "ICE": "remove", "sdp": b})
	}
	var verdicts []struct{ Est, N int }
	egressNode(t, limitVerdictDriver, in, &verdicts)
	replay, _ := limitRelay(t)
	lines := replay(cmds)
	if len(lines) != len(names) {
		t.Fatalf("%d of %d descriptions were answered", len(lines), len(names))
	}
	most := 0
	for i, l := range lines {
		t.Logf("%-30s script %d, relay %d %s", names[i], verdicts[i].N, l.Sections, l.Err)
		if l.Err == "" && l.Sections > verdicts[i].N {
			t.Errorf("%s: the relay finds %d sections, the script %d", names[i], l.Sections, verdicts[i].N)
		}
		most = max(most, l.Sections)
	}
	if most != 5 {
		t.Errorf("the relay found at most %d sections, want 5: the test does not see what it should", most)
	}
}
