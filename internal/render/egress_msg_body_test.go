// SPDX-License-Identifier: AGPL-3.0-only

package render

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

const msgBodyDriver = `
var fs = require("fs"), vm = require("vm");
global.KSR = { log: function () {}, pv: { get: function () { return null; }, seti: function () {}, sets: function () {} } };
vm.runInThisContext(fs.readFileSync(process.argv[2], "utf8"));
console.log(JSON.stringify(JSON.parse(fs.readFileSync(process.argv[3], "utf8")).map(function (c) {
  var r = msgCutBody(c.body, c.ct);
  if (r === null) { return { cut: false }; }
  return { cut: true, body: r.body, at: r.at, back: msgSpliceBody(r.body, c.ct, r.at) };
})));
`

// The message stream is taken out of the body, plain or one part of a multipart, and a declined one is put in its place in what goes back to that side.
func TestTheDeclinedStreamTakesThePlaceOfTheOneCutOut(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed")
	}
	stub := func(proto string) string { return "m=message 0 " + proto + " *\r\nc=IN IP4 0.0.0.0\r\n" }
	tls := strings.Replace(msgText, "TCP/MSRP", "TCP/TLS/MSRP", 1)
	pidf := mp("b", "application/pidf+xml", "<p/>") + "--b--\r\n"
	cases := []struct {
		name, ct, body string
		want, at, back string // at "": not cut
	}{
		{"plain", "application/sdp", msgHead + msgText + msgAudio, msgHead + msgAudio, "0:p", msgHead + stub("TCP/MSRP") + msgAudio},
		{"TLS, after the audio", "application/sdp", msgHead + msgAudio + tls, msgHead + msgAudio, "1:s", msgHead + msgAudio + stub("TCP/TLS/MSRP")},
		{"an unknown transport is not repeated", "application/sdp", msgHead + msgAudio + "m=message 2 UDP/evil.example *\r\n", msgHead + msgAudio, "1:p", msgHead + msgAudio + stub("TCP/MSRP")},
		{"multipart", "multipart/mixed;boundary=b", mp("b", "application/sdp", msgHead+msgAudio+msgText) + pidf, mp("b", "application/sdp", msgHead+msgAudio) + pidf, "1:p",
			mp("b", "application/sdp", msgHead+msgAudio+stub("TCP/MSRP")) + pidf},
		{"audio only", "application/sdp", msgHead + msgAudio, "", "", ""},
		{"not an SDP", "text/plain", msgHead + msgAudio + msgText, "", "", ""},
		{"a multipart that is not read", "multipart/mixed;boundary=b", mp("b", "application/sdp", msgHead+msgAudio+msgText), "", "", ""},
	}
	var in []map[string]string
	for _, c := range cases {
		in = append(in, map[string]string{"body": c.body, "ct": c.ct})
	}
	b, _ := json.Marshal(in)
	dir := t.TempDir()
	script := egressJS(config.Config{RTPEngine: config.RTPEngine{MediaAddresses: []string{"192.0.2.1"}}})
	for name, content := range map[string]string{"egress.js": script, "cases.json": string(b), "driver.js": msgBodyDriver} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	out, err := exec.CommandContext(context.Background(), node, filepath.Join(dir, "driver.js"), filepath.Join(dir, "egress.js"), filepath.Join(dir, "cases.json")).CombinedOutput() //nolint:gosec // runs the generated script on test data
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	var got []struct {
		Cut  bool   `json:"cut"`
		Body string `json:"body"`
		At   string `json:"at"`
		Back string `json:"back"`
	}
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for i, c := range cases {
		g := got[i]
		if g.Cut != (c.at != "") {
			t.Errorf("%s: cut %v", c.name, g.Cut)
			continue
		}
		if g.Cut && (g.Body != c.want || g.At != c.at || g.Back != c.back) {
			t.Errorf("%s:\n%q at %q\n%q", c.name, g.Body, g.At, g.Back)
		}
	}
}

// The script cuts before anything looks at the description and puts the declined stream back only after the check of what leaves.
func TestTheScriptCutsTheStreamBeforeTheChecksAndSplicesAfterThem(t *testing.T) {
	for _, c := range []config.Config{msrpRenderConfig(), emergencyConfig()} {
		f := msrpFiles(t, c)
		all := f["kamailio.cfg"] + f["routes.cfg"]
		for _, name := range []string{"route[RELAY] {", "onreply_route[MEDIA_REPLY] {"} {
			body := block(t, all, name)
			cut, pre := strings.Index(body, "route(MSG_CUT);"), strings.Index(body, "route(SDP_PRECHECK);")
			egress, splice := strings.LastIndex(body, "route(SDP_EGRESS);"), strings.Index(body, "route(MSG_SPLICE);")
			if cut < 0 || cut > pre || splice < egress {
				t.Errorf("%s: cut %d, check %d, egress %d, splice %d", name, cut, pre, egress, splice)
			}
		}
	}
}

// Kamailio hands a script its strings decoded from UTF-8: the body is read byte by byte, or a character beyond Latin-1 would turn into other bytes on the way
// out, after every check.
const msgBytesDriver = `
var fs = require("fs"), vm = require("vm");
var raw = Buffer.from(fs.readFileSync(process.argv[3], "utf8"), "base64"), vars = {};
global.KSR = { log: function () {}, pv: {
  get: function (n) {
    if (n === "$rb") { return raw.toString("utf8"); }
    if (n === "$(rb{s.encode.hexa})") { return raw.toString("hex"); }
    if (n === "$cT") { return "application/sdp"; }
    return vars[n];
  },
  seti: function (n, v) { vars[n] = v; }, sets: function (n, v) { vars[n] = v; } } };
vm.runInThisContext(fs.readFileSync(process.argv[2], "utf8"));
osbc_msg_cut();
if (vars["$var(msgcut)"] !== 1) { console.log("not cut"); process.exit(0); }
var cut = vars["$var(msgbody)"];
raw = Buffer.from(cut, "hex");
osbc_msg_splice();
console.log(cut + " " + vars["$var(msgbody)"]);
`

func TestEveryByteOfABodyCrossesTheCutAndTheSpliceAsItWas(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed")
	}
	rest := msgHead + "i=München – Leitstelle €€ ༀ 🚑\r\n" + msgAudio + "a=x:é\xff\x80\r\n"
	dir := t.TempDir()
	script := egressJS(config.Config{RTPEngine: config.RTPEngine{MediaAddresses: []string{"192.0.2.1"}}})
	for name, content := range map[string]string{"egress.js": script, "body.b64": base64.StdEncoding.EncodeToString([]byte(rest + msgText)), "driver.js": msgBytesDriver} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	out, err := exec.CommandContext(context.Background(), node, filepath.Join(dir, "driver.js"), filepath.Join(dir, "egress.js"), filepath.Join(dir, "body.b64")).CombinedOutput() //nolint:gosec // runs the generated script on test data
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	cut, spliced, ok := strings.Cut(strings.TrimSpace(string(out)), " ")
	if !ok {
		t.Fatal(string(out))
	}
	if cut != hex.EncodeToString([]byte(rest)) {
		t.Errorf("cut: %s", cut)
	}
	if want := hex.EncodeToString([]byte(rest + "m=message 0 TCP/MSRP *\r\nc=IN IP4 0.0.0.0\r\n")); spliced != want {
		t.Errorf("splice: %s\nwant %s", spliced, want)
	}
}

// A side's place for a stream is what its last description that was carried had: written when it was, and cleared when it had none.
func TestTheStreamsPlaceIsKeptOnlyFromACarriedDescription(t *testing.T) {
	for _, c := range []config.Config{msrpRenderConfig(), emergencyConfig()} {
		f := msrpFiles(t, c)
		all := f["kamailio.cfg"] + f["routes.cfg"]
		for _, name := range []string{"route[RELAY] {", "onreply_route[MEDIA_REPLY] {"} {
			body := block(t, all, name)
			ok, keep := strings.Index(body, "if ($var(mediaok) == 1) {"), strings.Index(body, "route(MSG_KEEP);")
			if ok < 0 || keep < ok || strings.Contains(body, "$dlg_var(msg_c) = $var(msgat);") {
				t.Errorf("%s: carried at %d, kept at %d", name, ok, keep)
			}
		}
		keep := block(t, all, "route[MSG_KEEP] {")
		if !strings.Contains(keep, "$dlg_var(msg_c) = $null;") || !strings.Contains(keep, "$dlg_var(msg_t) = $null;") {
			t.Error(keep)
		}
	}
}

// With forking, only the fork that answered says what the trunk's side has: a late reply of another changes nothing.
func TestALateReplyOfAnotherForkChangesNoPlace(t *testing.T) {
	f := msrpFiles(t, emergencyConfig())
	keep := block(t, f["kamailio.cfg"]+f["routes.cfg"], "route[MSG_KEEP] {")
	skip := strings.Index(keep, "$rm != $null && $dlg_var(msg_tt) != $null && $tt != $dlg_var(msg_tt)")
	note := strings.Index(keep, "$dlg_var(msg_tt) = $tt;")
	if skip < 0 || note < skip || !strings.Contains(keep, `status =~ "^2"`) {
		t.Error(keep)
	}
}
