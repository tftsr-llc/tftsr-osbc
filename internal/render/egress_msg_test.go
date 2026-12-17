// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

const msgDriver = `
var fs = require("fs"), vm = require("vm");
global.KSR = { log: function () {}, pv: { get: function () { return null; }, seti: function () {}, sets: function () {} } };
vm.runInThisContext(fs.readFileSync(process.argv[2], "utf8"));
console.log(JSON.stringify(JSON.parse(fs.readFileSync(process.argv[3], "utf8")).map(function (sdp) {
  var body = Buffer.from(sdp, "utf8").toString("latin1"), r = msgCut(body);
  if (r === null) { return { cut: false }; }
  var text = function (s) { return Buffer.from(s, "latin1").toString("utf8"); };
  return { cut: true, rest: text(r.rest), sections: r.msgs.map(function (m) { return text(m.s); }), whole: msgSplice(r.rest, r.msgs) === body };
})));
`

const (
	msgHead  = "v=0\r\no=- 1 1 IN IP4 10.0.0.5\r\ns=-\r\nc=IN IP4 10.0.0.5\r\nt=0 0\r\n"
	msgAudio = "m=audio 40000 RTP/AVP 0\r\na=sendrecv\r\n"
	msgText  = "m=message 40001 TCP/MSRP *\r\na=accept-types:text/plain\r\na=path:msrp://10.0.0.5:40001/a;tcp\r\na=setup:active\r\n"
)

// The message section of a description with other streams is taken out whole, and put back where it was. Where the readings of the lines do not agree on the
// sections, nothing is taken out: the description is then refused as it always was.
func TestTheMessageSectionIsCutOutAndPutBack(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed")
	}
	cases := []struct {
		name, sdp, rest string
		sections        []string // none: not cut
	}{
		{"after the audio", msgHead + msgAudio + msgText, msgHead + msgAudio, []string{msgText}},
		{"before the audio", msgHead + msgText + msgAudio, msgHead + msgAudio, []string{msgText}},
		{"between two streams", msgHead + msgAudio + msgText + "m=video 40002 RTP/AVP 96\r\n", msgHead + msgAudio + "m=video 40002 RTP/AVP 96\r\n", []string{msgText}},
		{"two message streams", msgHead + msgText + msgAudio + msgText, msgHead + msgAudio, []string{msgText, msgText}},
		{"bare line feeds", "v=0\nm=audio 1 RTP/AVP 0\nm=message 2 TCP/MSRP *\na=path:x\n", "v=0\nm=audio 1 RTP/AVP 0\n", []string{"m=message 2 TCP/MSRP *\na=path:x\n"}},
		{"no line end at the end", msgHead + msgAudio + "m=message 2 TCP/MSRP *", msgHead + msgAudio, []string{"m=message 2 TCP/MSRP *"}},
		{"bytes above 127", msgHead + msgAudio + "m=message 2 TCP/MSRP *\r\ni=café\r\n", msgHead + msgAudio, []string{"m=message 2 TCP/MSRP *\r\ni=café\r\n"}},
		{"only a message stream", msgHead + msgText, "", nil},
		{"only audio", msgHead + msgAudio, "", nil},
		{"a section after a lone carriage return", msgHead + msgAudio + "i=x\rm=message 2 TCP/MSRP *\r\n", "", nil},
		{"an audio line inside the message section", msgHead + msgAudio + msgText + "i=x\rm=audio 9 RTP/AVP 0\r\n", "", nil},
		{"white space before a media line", msgHead + msgAudio + msgText + " m=audio 9 RTP/AVP 0\r\n", "", nil},
		{"an upper case media line", msgHead + msgAudio + msgText + "M=audio 9 RTP/AVP 0\r\n", "", nil},
		{"another spelling of the media", msgHead + msgAudio + "m=MESSAGE 2 TCP/MSRP *\r\n", "", nil},
		{"nothing", "", "", nil},
	}
	var in []string
	for _, c := range cases {
		in = append(in, c.sdp)
	}
	b, _ := json.Marshal(in)
	dir := t.TempDir()
	script := egressJS(config.Config{RTPEngine: config.RTPEngine{MediaAddresses: []string{"192.0.2.1"}}})
	for name, content := range map[string]string{"egress.js": script, "cases.json": string(b), "driver.js": msgDriver} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	out, err := exec.CommandContext(context.Background(), node, filepath.Join(dir, "driver.js"), filepath.Join(dir, "egress.js"), filepath.Join(dir, "cases.json")).CombinedOutput() //nolint:gosec // runs the generated script on test data
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	var got []struct {
		Cut      bool     `json:"cut"`
		Rest     string   `json:"rest"`
		Sections []string `json:"sections"`
		Whole    bool     `json:"whole"`
	}
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for i, c := range cases {
		g := got[i]
		if g.Cut != (c.sections != nil) {
			t.Errorf("%s: cut %v", c.name, g.Cut)
			continue
		}
		if c.sections == nil {
			continue
		}
		if g.Rest != c.rest || !g.Whole || len(g.Sections) != len(c.sections) {
			t.Errorf("%s: %q, %d sections, whole again %v", c.name, g.Rest, len(g.Sections), g.Whole)
			continue
		}
		for j := range c.sections {
			if g.Sections[j] != c.sections[j] {
				t.Errorf("%s: section %q", c.name, g.Sections[j])
			}
		}
	}
}
