// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

const recCodecsDriver = `
var fs = require("fs"), vm = require("vm");
global.KSR = { log: function () {}, pv: { get: function () { return null; }, seti: function () {}, sets: function () {} } };
vm.runInThisContext(fs.readFileSync(process.argv[2], "utf8"));
console.log(JSON.stringify(JSON.parse(fs.readFileSync(process.argv[3], "utf8")).map(recCodecs)));
`

// The codecs of a description, as they are kept for the recording of a call that is taken over: only what is well formed, limited in length, and nothing at all of
// a description that could be read in two ways.
func TestTheCodecsOfADescriptionAreReadStrictly(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed")
	}
	head := "v=0\r\no=- 1 1 IN IP4 192.0.2.5\r\ns=-\r\nc=IN IP4 192.0.2.5\r\nt=0 0\r\n"
	long := strings.Repeat("a", 201)
	var many, manyMaps string
	for i := 96; i < 128; i++ {
		many += " " + itoa3(i)
		manyMaps += "a=rtpmap:" + itoa3(i) + " AMR/8000\r\na=fmtp:" + itoa3(i) + " octet-align=1;mode-set=0,2,4,7\r\n"
	}
	cases := []struct{ name, body, want string }{
		{"a wireless call", head + "m=audio 4000 RTP/SAVP 97 98 0 101\r\na=rtpmap:97 AMR-WB/16000/1\r\na=fmtp:97 mode-set=0,1,2; octet-align=1\r\na=rtpmap:98 EVS/16000\r\na=rtpmap:101 telephone-event/8000\r\na=fmtp:101 0-15\r\n",
			"97 AMR-WB/16000/1 mode-set=0,1,2; octet-align=1|98 EVS/16000|0 PCMU/8000|101 telephone-event/8000 0-15"},
		{"a browser", head + "m=audio 4000 UDP/TLS/RTP/SAVPF 111 0\r\na=rtpmap:111 opus/48000/2\r\na=fmtp:111 minptime=10;useinbandfec=1\r\n", "111 opus/48000/2 minptime=10;useinbandfec=1|0 PCMU/8000"},
		{"not RTP", head + "m=audio 4000 TCP/MSRP *\r\n", ""},
		{"only line feeds", strings.ReplaceAll(head+"m=audio 4000 RTP/AVP 8\r\n", "\r\n", "\n"), "8 PCMA/8000"},
		{"video beside it", head + "m=audio 4000 RTP/AVP 96\r\na=rtpmap:96 opus/48000/2\r\nm=video 4002 RTP/AVP 96\r\na=rtpmap:96 H264/90000\r\n", "96 opus/48000/2"},
		{"a dead audio line before it", head + "m=audio 0 RTP/AVP 18\r\nm=audio 4000 RTP/AVP 0\r\n", "0 PCMU/8000"},
		{"two audio streams", head + "m=audio 4000 RTP/AVP 0\r\nm=audio 4002 RTP/AVP 8\r\n", ""},
		{"no audio", head + "m=video 4002 RTP/AVP 96\r\n", ""},
		{"a number mapped twice", head + "m=audio 4000 RTP/AVP 96\r\na=rtpmap:96 opus/48000/2\r\na=rtpmap:96 AMR/8000\r\n", ""},
		{"parameters given twice", head + "m=audio 4000 RTP/AVP 96 0\r\na=rtpmap:96 AMR/8000\r\na=fmtp:96 octet-align=1\r\na=fmtp:96 octet-align=0\r\n", ""},
		{"a dynamic number with no name", head + "m=audio 4000 RTP/AVP 96 0\r\n", "0 PCMU/8000"},
		{"a name that is not one", head + "m=audio 4000 RTP/AVP 96 0\r\na=rtpmap:96 AM|R/8000\r\n", "0 PCMU/8000"},
		{"parameters with characters that are not allowed", head + "m=audio 4000 RTP/AVP 96 0\r\na=rtpmap:96 AMR/8000\r\na=fmtp:96 a|1 AMR/8000\r\n", "0 PCMU/8000"},
		{"parameters that are too long", head + "m=audio 4000 RTP/AVP 96 0\r\na=rtpmap:96 AMR/8000\r\na=fmtp:96 " + long + "\r\n", "0 PCMU/8000"},
		{"a number over 127", head + "m=audio 4000 RTP/AVP 128 0\r\na=rtpmap:128 AMR/8000\r\n", "0 PCMU/8000"},
		{"a line of another part", "--b\r\nContent-Type: application/sdp\r\n\r\n" + head + "m=audio 4000 RTP/AVP 96\r\n--b\r\n\r\na=rtpmap:96 opus/48000/2\r\n--b--\r\n", ""},
		{"nothing", "", ""},
	}
	cases = append(cases, struct{ name, body, want string }{"more than there is room for", head + "m=audio 4000 RTP/AVP" + many + "\r\n" + manyMaps, "limit"})
	var bodies []string
	for _, c := range cases {
		bodies = append(bodies, c.body)
	}
	b, _ := json.Marshal(bodies)
	dir := t.TempDir()
	for name, content := range map[string]string{"egress.js": egressJS(config.Config{RTPEngine: config.RTPEngine{MediaAddresses: []string{"192.0.2.1"}}}), "cases.json": string(b), "driver.js": recCodecsDriver} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	out, err := exec.CommandContext(context.Background(), node, filepath.Join(dir, "driver.js"), filepath.Join(dir, "egress.js"), filepath.Join(dir, "cases.json")).CombinedOutput() //nolint:gosec // runs the generated script on test data
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	var got []string
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for i, c := range cases {
		if c.want == "limit" {
			if len(got[i]) > 600 || len(got[i]) < 500 || !strings.HasSuffix(got[i], " AMR/8000 octet-align=1;mode-set=0,2,4,7") {
				t.Errorf("%s: %d bytes, %q", c.name, len(got[i]), got[i])
			}
			continue
		}
		if got[i] != c.want {
			t.Errorf("%s: %q, want %q", c.name, got[i], c.want)
		}
	}
}

func itoa3(n int) string { b, _ := json.Marshal(n); return string(b) }
