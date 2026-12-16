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
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// mpCase is a body and a Content-Type, and what the reader of the structure must say of them.
type mpCase struct {
	Name   string `json:"name"`
	CT     string `json:"ct"`
	Body   string `json:"body"`
	Want   string `json:"want"`   // "none" (leave it to the relay), "split" or "refuse" (null as well: the config's checks then refuse it)
	SDP    string `json:"sdp"`    // the SDP bytes it must hand over
	Reform bool   `json:"reform"` // pre + sdp + post is the body
}

const mpSDP = "v=0\r\no=- 1 1 IN IP4 10.0.0.5\r\ns=-\r\nc=IN IP4 10.0.0.5\r\nt=0 0\r\nm=audio 40000 RTP/AVP 0\r\n"

func mp(b, typ, content string) string {
	return "--" + b + "\r\nContent-Type: " + typ + "\r\n\r\n" + content + "\r\n"
}

func mpCases() []mpCase {
	alt := mp("alt1", "text/plain", "hello") + mp("alt1", "application/sdp", mpSDP) + "--alt1--\r\n"
	return []mpCase{
		{Name: "alternative", CT: "multipart/alternative;boundary=alt1", Body: alt, Want: "split", SDP: mpSDP},
		{Name: "related with a type parameter first", CT: `multipart/related; type="application/sdp"; boundary="rel 1"`,
			Body: mp("rel 1", "application/sdp", mpSDP) + mp("rel 1", "application/pidf+xml", "<p/>") + "--rel 1--\r\n", Want: "split", SDP: mpSDP},
		{Name: "mixed with the SDP as a part: the relay reads it", CT: "multipart/mixed;boundary=b", Body: mp("b", "application/sdp", mpSDP) + "--b--\r\n", Want: "none"},
		{Name: "mixed with a nested alternative", CT: "multipart/mixed;boundary=bnd1",
			Body: mp("bnd1", "multipart/alternative;boundary=alt1", mp("alt1", "text/plain", "hi")+mp("alt1", "application/sdp", mpSDP)+"--alt1--") + mp("bnd1", "application/pidf+xml", "<p/>") + "--bnd1--\r\n", Want: "split", SDP: mpSDP},
		// the relay's own reader fails on text after the closing delimiter of a top-level multipart/mixed (it takes it for a part header): the SDP is handed over alone
		{Name: "mixed with an epilogue: the relay cannot read it", CT: "multipart/mixed;boundary=b", Body: mp("b", "application/pidf+xml", "<p/>") + mp("b", "application/sdp", mpSDP) + "--b--\r\nepilogue\r\n", Want: "split", SDP: mpSDP},
		{Name: "mixed with an SDP part first and an epilogue", CT: "multipart/mixed;boundary=b", Body: "preamble\r\n" + mp("b", "application/sdp", mpSDP) + mp("b", "application/pidf+xml", "<p/>") + "--b--\r\nepilogue\r\n", Want: "split", SDP: mpSDP},
		{Name: "mixed with only line ends after the closing delimiter: the relay reads it", CT: "multipart/mixed;boundary=b", Body: mp("b", "application/sdp", mpSDP) + "--b--\r\n\r\n", Want: "none"},
		{Name: "bare line feeds", CT: "multipart/alternative;boundary=alt1", Body: strings.ReplaceAll(alt, "\r\n", "\n"), Want: "split", SDP: strings.ReplaceAll(mpSDP, "\r\n", "\n")},
		{Name: "a preamble and an epilogue are kept", CT: "multipart/alternative;boundary=alt1", Body: "preamble\r\n" + alt + "epilogue\r\n", Want: "split", SDP: mpSDP},
		{Name: "folded part header", CT: "multipart/alternative;boundary=alt1", Body: "--alt1\r\nContent-Type: application/sdp;\r\n charset=utf-8\r\n\r\n" + mpSDP + "\r\n--alt1--\r\n", Want: "split", SDP: mpSDP},
		{Name: "two SDP parts", CT: "multipart/alternative;boundary=alt1", Body: mp("alt1", "application/sdp", mpSDP) + mp("alt1", "application/sdp", mpSDP) + "--alt1--\r\n", Want: "none"},
		{Name: "no SDP part", CT: "multipart/alternative;boundary=alt1", Body: mp("alt1", "text/plain", "a") + "--alt1--\r\n", Want: "none"},
		{Name: "four levels", CT: "multipart/mixed;boundary=d1",
			Body: mp("d1", "multipart/alternative;boundary=d2", mp("d2", "multipart/related;boundary=d3", mp("d3", "multipart/mixed;boundary=d4", mp("d4", "application/sdp", mpSDP)+"--d4--")+"--d3--")+"--d2--") + "--d1--\r\n", Want: "none"},
		{Name: "an encoded part", CT: "multipart/alternative;boundary=alt1", Body: "--alt1\r\nContent-Type: application/sdp\r\nContent-Transfer-Encoding: base64\r\n\r\ndj0w\r\n--alt1--\r\n", Want: "none"},
		{Name: "an encoding the relay cannot read, on another part", CT: "multipart/alternative;boundary=alt1", Body: "--alt1\r\nContent-Type: text/plain\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nx\r\n" + mp("alt1", "application/sdp", mpSDP) + "--alt1--\r\n", Want: "none"},
		{Name: "a repeated part Content-Type", CT: "multipart/alternative;boundary=alt1", Body: "--alt1\r\nContent-Type: text/plain\r\nContent-Type: application/sdp\r\n\r\n" + mpSDP + "\r\n--alt1--\r\n", Want: "none"},
		{Name: "no closing delimiter", CT: "multipart/alternative;boundary=alt1", Body: mp("alt1", "application/sdp", mpSDP), Want: "none"},
		{Name: "a header line that is not a header", CT: "multipart/alternative;boundary=alt1", Body: "--alt1\r\nnot a header\r\n\r\n" + mpSDP + "\r\n--alt1--\r\n", Want: "none"},
		{Name: "two boundaries", CT: "multipart/alternative;boundary=a;boundary=b", Body: alt, Want: "none"},
		{Name: "a boundary of characters that are not allowed", CT: "multipart/alternative;boundary=a\"b", Body: alt, Want: "none"},
		{Name: "a boundary that is a prefix of another line", CT: "multipart/alternative;boundary=alt", Body: "--alt1\r\nContent-Type: application/sdp\r\n\r\n" + mpSDP + "\r\n--alt1--\r\n", Want: "none"},
		{Name: "digest is not read", CT: "multipart/digest;boundary=alt1", Body: alt, Want: "none"},
		{Name: "a plain SDP", CT: "application/sdp", Body: mpSDP, Want: "none"},
		{Name: "NUL in the SDP", CT: "multipart/alternative;boundary=alt1", Body: mp("alt1", "application/sdp", "v=0\u0000\r\n") + "--alt1--\r\n", Want: "none"},
		{Name: "an empty SDP part", CT: "multipart/alternative;boundary=alt1", Body: mp("alt1", "application/sdp", "") + "--alt1--\r\n", Want: "none"},
		{Name: "17 parts", CT: "multipart/alternative;boundary=alt1", Body: strings.Repeat(mp("alt1", "text/plain", "x"), 16) + mp("alt1", "application/sdp", mpSDP) + "--alt1--\r\n", Want: "none"},
		{Name: "the compact header names the SDP part", CT: "multipart/alternative;boundary=alt1", Body: "--alt1\r\nc: application/sdp\r\n\r\n" + mpSDP + "\r\n--alt1\r\nContent-Type: text/plain\r\n\r\nx\r\n--alt1--\r\n", Want: "split", SDP: mpSDP},
		{Name: "the compact header and Content-Type are two", CT: "multipart/alternative;boundary=alt1", Body: "--alt1\r\nc: text/plain\r\nContent-Type: application/sdp\r\n\r\n" + mpSDP + "\r\n--alt1--\r\n", Want: "none"},
		{Name: "lone carriage returns are not line ends of the structure", CT: "multipart/alternative;boundary=alt1", Body: strings.ReplaceAll(alt, "\r\n", "\r"), Want: "none"},
		{Name: "a delimiter after the closing one", CT: "multipart/alternative;boundary=alt1", Body: alt + mp("alt1", "application/sdp", mpSDP) + "--alt1--\r\n", Want: "none"},
		{Name: "an SDP in the preamble is not a part", CT: "multipart/alternative;boundary=alt1", Body: mpSDP + alt, Want: "split", SDP: mpSDP},
		{Name: "the inner boundary is the outer one", CT: "multipart/mixed;boundary=b", Body: mp("b", "multipart/alternative;boundary=b", mp("b", "application/sdp", mpSDP)+"--b--") + "--b--\r\n", Want: "none"},
		{Name: "the inner boundary differs in case only", CT: "multipart/mixed;boundary=bnd", Body: mp("bnd", "multipart/alternative;boundary=BND", mp("BND", "application/sdp", mpSDP)+"--BND--") + "--bnd--\r\n", Want: "split", SDP: mpSDP},
		{Name: "bytes above 127 are kept", CT: "multipart/alternative;boundary=alt1", Body: "--alt1\r\nContent-Type: text/plain\r\n\r\ncaf\u00e9 \u00ff\r\n--alt1\r\nContent-Type: application/sdp\r\n\r\n" + strings.Replace(mpSDP, "s=-", "s=caf\u00e9", 1) + "\r\n--alt1--\r\n\u00e9", Want: "split", SDP: strings.Replace(mpSDP, "s=-", "s=caf\u00e9", 1)},
		{Name: "a very long Content-Type", CT: "multipart/alternative;boundary=alt1;" + strings.Repeat("a=b;", 400), Body: alt, Want: "none"},
		{Name: "more than 16 parameters", CT: "multipart/alternative;" + strings.Repeat("a=b;", 17) + "boundary=alt1", Body: alt, Want: "none"},
		{Name: "a Content-Type with a control character", CT: "multipart/alternative;boundary=alt1\x01", Body: alt, Want: "none"},
	}
}

const mpDriver = `
var fs = require("fs"), vm = require("vm");
var KSR = { log: function () {}, pv: { get: function () { return null; }, seti: function () {}, sets: function () {} } };
global.KSR = KSR;
vm.runInThisContext(fs.readFileSync(process.argv[2], "utf8"));
var cases = JSON.parse(fs.readFileSync(process.argv[3], "utf8"));
var out = cases.map(function (c) {
  var body = Buffer.from(c.body, "utf8").toString("latin1");
  var r;
  try { r = mpSplit(body, c.ct); } catch (e) { return { name: c.name, got: "error: " + e }; }
  if (r === null) { return { name: c.name, got: "none" }; }
  return { name: c.name, got: "split", sdp: Buffer.from(r.sdp, "latin1").toString("utf8"), reform: (r.pre + r.sdp + r.post) === body };
});
console.log(JSON.stringify(out));
`

// The reader of the structure runs under node here (the script itself runs inside Kamailio, where the live tests drive it).
func TestTheMultipartReaderFindsTheOneSDPAndLeavesWhatItIsNotSureOf(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed")
	}
	dir := t.TempDir()
	script := egressJS(config.Config{RTPEngine: config.RTPEngine{MediaAddresses: []string{"192.0.2.1"}}})
	cases := mpCases()
	b, _ := json.Marshal(cases)
	for name, content := range map[string]string{"egress.js": script, "cases.json": string(b), "driver.js": mpDriver} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	out, err := exec.CommandContext(context.Background(), node, filepath.Join(dir, "driver.js"), filepath.Join(dir, "egress.js"), filepath.Join(dir, "cases.json")).CombinedOutput() //nolint:gosec // runs the generated script on test data
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	var got []struct {
		Name   string `json:"name"`
		Got    string `json:"got"`
		SDP    string `json:"sdp"`
		Reform bool   `json:"reform"`
	}
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for i, c := range cases {
		g := got[i]
		if g.Got != c.Want {
			t.Errorf("%s: %q, want %q", c.Name, g.Got, c.Want)
			continue
		}
		if c.Want == "split" && (g.SDP != c.SDP || !g.Reform) {
			t.Errorf("%s: handed over %q (pieces put together again: %v), want %q", c.Name, g.SDP, g.Reform, c.SDP)
		}
	}
}

const mpEdgeDriver = `
var fs = require("fs"), vm = require("vm");
global.KSR = { log: function () {}, pv: { get: function () { return null; }, seti: function () {}, sets: function () {} } };
vm.runInThisContext(fs.readFileSync(process.argv[2], "utf8"));
var cases = JSON.parse(fs.readFileSync(process.argv[3], "utf8"));
console.log(JSON.stringify(cases.map(function (c) { return edgeBad(c.s); })));
`

// The bytes around the SDP, which the relay is not given, may carry no address and no candidate, in any form, and not an address of the relay either.
func TestTheBytesAroundTheSDPCarryNoAddressAndNoCandidate(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed")
	}
	type edge struct {
		S   string `json:"s"`
		Bad bool   `json:"-"`
	}
	cases := []struct {
		name string
		s    string
		bad  bool
	}{
		{"nothing", "--alt1\r\nContent-Type: text/plain\r\n\r\nhello\r\n--alt1\r\nContent-Type: application/sdp\r\n\r\n", false},
		{"a PIDF part", "--b\r\nContent-Type: application/pidf+xml\r\n\r\n<presence entity=\"pres:a@example.org\"><ca:NAM>Main St 10.5</ca:NAM></presence>\r\n--b--\r\n", false},
		{"a connection line", "hello\r\nc=IN IP4 192.0.2.77\r\n", true},
		{"a connection line with the relay's own address", "c=IN IP4 192.0.2.1\r\n", true},
		{"a short-form candidate", "a=candidate:1 1 UDP 2130706431 10.0.5 40000 typ host\r\n", true},
		{"a candidate by host name", "a=candidate:1 1 UDP 2130706431 pbx1.corp.internal 40000 typ host\r\n", true},
		{"a connection line after a lone carriage return", "x\rc=IN IP6 ::1\r\n", true},
		{"an origin line", "o=- 1 1 IN IP4 10.0.0.5\r\n", true},
		{"an address after unicode white space", "\u00c2\u00a0c=IN IP4 10.0.0.5\r\n", true},
		{"an address between non-breaking spaces", "c=IN\u00c2\u00a0IP4\u00c2\u00a0evil.example\r\n", true},
		{"a connection line after a vertical tab", "hello\vc=IN IP4 evil.example\r\n", true},
		{"a connection line after a file separator", "hello\x1cc=IN IP4 evil.example\r\n", true},
		{"a connection line after a unicode line separator", "hello\u00e2\u0080\u00a8c=IN IP4 evil.example\r\n", true},
		{"civic text with the byte 0x85 inside UTF-8 letters", "<ca:A3>W\u00c4\u0085chock \u00c3\u0085se</ca:A3>\r\n", false},
		{"a fingerprint outside the SDP part (refused on purpose)", "a=fingerprint:sha-256 AB:CD:EF:01\r\n", true},
		{"the word candidate in a civic address", "<ca:NAM>Candidate Training Centre</ca:NAM>\r\n", false},
	}
	var in []edge
	for _, c := range cases {
		in = append(in, edge{S: c.s})
	}
	dir := t.TempDir()
	b, _ := json.Marshal(in)
	for name, content := range map[string]string{"egress.js": egressJS(config.Config{RTPEngine: config.RTPEngine{MediaAddresses: []string{"192.0.2.1"}}}), "cases.json": string(b), "driver.js": mpEdgeDriver} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	out, err := exec.CommandContext(context.Background(), node, filepath.Join(dir, "driver.js"), filepath.Join(dir, "egress.js"), filepath.Join(dir, "cases.json")).CombinedOutput() //nolint:gosec // runs the generated script on test data
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	var got []bool
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for i, c := range cases {
		if got[i] != c.bad {
			t.Errorf("%s: %v, want %v", c.name, got[i], c.bad)
		}
	}
}

// Hostile input is read in bounded time: a Content-Type of thousands of parameters, thousands of folded header lines, a body of nothing but delimiters.
func TestTheMultipartReaderIsBoundedOnHostileInput(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed")
	}
	hostile := []mpCase{
		{Name: "parameters", CT: "multipart/alternative;" + strings.Repeat("a=b;", 7000) + "boundary=x", Body: "--x\r\n\r\n--x--\r\n", Want: "none"},
		{Name: "folded lines", CT: "multipart/alternative;boundary=x", Body: "--x\r\nContent-Type: text/plain\r\n" + strings.Repeat(" a\r\n", 6000) + "\r\nx\r\n--x--\r\n", Want: "none"},
		{Name: "delimiters", CT: "multipart/alternative;boundary=x", Body: strings.Repeat("--x\r\n", 5000) + "--x--\r\n", Want: "none"},
		{Name: "newlines", CT: "multipart/alternative;boundary=x", Body: strings.Repeat("\n", 30000), Want: "none"},
	}
	dir := t.TempDir()
	b, _ := json.Marshal(hostile)
	for name, content := range map[string]string{"egress.js": egressJS(config.Config{RTPEngine: config.RTPEngine{MediaAddresses: []string{"192.0.2.1"}}}), "cases.json": string(b), "driver.js": mpDriver} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, node, filepath.Join(dir, "driver.js"), filepath.Join(dir, "egress.js"), filepath.Join(dir, "cases.json")).CombinedOutput() //nolint:gosec // runs the generated script on test data
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if !strings.Contains(string(out), `"got":"none"`) || strings.Contains(string(out), "error") {
		t.Errorf("%s", out)
	}
}

// The contents of the parts beside the one SDP part cross as they were sent, addresses and candidates and all. What the relay does not rewrite and is not such
// a part (the preamble, the epilogue, the SDP's own lines) is still screened, and so is everything when the SDP part is not located for sure.
const mpSplitDriver = `
var fs = require("fs"), vm = require("vm");
var cases = JSON.parse(fs.readFileSync(process.argv[3], "utf8"));
var state;
global.KSR = { warn: function () {}, pv: {
  get: function (k) { return state.get[k] === undefined ? null : state.get[k]; },
  seti: function (k, v) { state.set[k] = v; },
  sets: function (k, v) { state.set[k] = v; return true; } } };
vm.runInThisContext(fs.readFileSync(process.argv[2], "utf8"));
var out = cases.map(function (c) {
  state = { get: { "$(rb{s.encode.hexa})": Buffer.from(c.body, "utf8").toString("hex"), "$cT": c.ct, "$cl": Buffer.byteLength(c.body, "utf8"), "$var(nonsdp)": 0 }, set: {} };
  try { if (c.fn === "post") { osbc_post(); } else { osbc_mp_split(); } } catch (e) { return { name: c.name, err: String(e) }; }
  return { name: c.name, edge: state.set["$var(mpedge)"], flat: state.set["$var(mpflat)"], egress: state.set["$var(egress)"] };
});
console.log(JSON.stringify(out));
`

func TestASiblingPartOfAMultipartTheRelayReadsItselfIsScreenedToo(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed")
	}
	const cand = "a=candidate:1 1 UDP 2130706431 pbx1.corp.internal 40000 typ host\r\n"
	const mdns = "a=candidate:1 1 UDP 2130706431 5f1d8a2e-3c4b-4d5e-8f60-123456789abc.local 40000 typ host\r\n"
	sdp := mpSDP
	sdpP := strings.ReplaceAll(mpSDP, "10.0.0.5", "192.0.2.1") // what the relay writes
	pidf := mp("b", "application/pidf+xml", "<presence entity=\"pres:a@example.org\"><contact>sip:psap@192.0.2.50</contact><ca:NAM>Main St 10.5</ca:NAM></presence>")
	ecd := mp("b", "application/EmergencyCallData.ProviderInfo+xml", "<pi:ProviderID>carrier.example.com</pi:ProviderID>")
	type tc struct {
		Name string `json:"name"`
		Fn   string `json:"fn"`
		CT   string `json:"ct"`
		Body string `json:"body"`
		// what must come out: edge 1 and egress 1 when refused
		Refuse bool `json:"-"`
	}
	const mixed = "multipart/mixed;boundary=b"
	cases := []tc{
		{Name: "no epilogue, host-name candidate in a text/plain sibling after the SDP", Fn: "split", CT: mixed, Body: mp("b", "application/sdp", sdp) + mp("b", "text/plain", cand) + "--b--\r\n"},
		{Name: "no epilogue, host-name candidate in a text/plain sibling before the SDP", Fn: "split", CT: mixed, Body: mp("b", "text/plain", cand) + mp("b", "application/sdp", sdp) + "--b--\r\n"},
		{Name: "no epilogue, mDNS candidate in a sibling", Fn: "split", CT: mixed, Body: mp("b", "application/sdp", sdp) + mp("b", "text/plain", mdns) + "--b--\r\n"},
		{Name: "no epilogue, a connection line in a sibling", Fn: "split", CT: mixed, Body: mp("b", "application/sdp", sdp) + mp("b", "text/plain", "c=IN IP4 192.0.2.77\r\n") + "--b--\r\n", Refuse: true},
		{Name: "no epilogue, a preamble with a candidate", Fn: "split", CT: mixed, Body: cand + mp("b", "application/sdp", sdp) + "--b--\r\n", Refuse: true},
		{Name: "no epilogue, PIDF-LO and EmergencyCallData siblings", Fn: "split", CT: mixed, Body: mp("b", "application/sdp", sdp) + pidf + ecd + "--b--\r\n"},
		{Name: "no epilogue, siblings first", Fn: "split", CT: mixed, Body: pidf + ecd + mp("b", "application/sdp", sdp) + "--b--\r\n"},
		// a sibling part the structure reader cannot read because its encoding hides the content: refused, not passed (fail closed)
		{Name: "a sibling with a folded Content-Transfer-Encoding", Fn: "split", CT: mixed, Body: mp("b", "application/sdp", sdp) + "--b\r\nContent-Type: text/plain\r\nContent-Transfer-Encoding:\r\n\tbase64\r\n\r\nYT1jYW5kaWRhdGU6MSAxIFVEUCAxIHBieDEuY29ycC5pbnRlcm5hbCA0MDAwMCB0eXAgaG9zdA==\r\n--b--\r\n", Refuse: true},
		{Name: "a sibling with a Content-Encoding", Fn: "split", CT: mixed, Body: mp("b", "application/sdp", sdp) + "--b\r\nContent-Type: text/plain\r\nContent-Encoding: gzip\r\n\r\nxx\r\n--b--\r\n", Refuse: true},
		{Name: "a sibling with an unknown Content-Transfer-Encoding", Fn: "split", CT: mixed, Body: mp("b", "application/sdp", sdp) + "--b\r\nContent-Type: text/plain\r\nContent-Transfer-Encoding: x-uuencode\r\n\r\nxx\r\n--b--\r\n", Refuse: true},
		{Name: "a sibling with a folded 7bit is read", Fn: "split", CT: mixed, Body: mp("b", "application/sdp", sdp) + "--b\r\nContent-Type: text/plain\r\nContent-Transfer-Encoding:\r\n\t7bit\r\n\r\nhello\r\n--b--\r\n"},
		// free text that is not an address, a candidate or a connection line crosses
		{Name: "free text with a time and a decimal", Fn: "split", CT: mixed, Body: mp("b", "application/sdp", sdp) + mp("b", "text/plain", "T=12:30:05 caller on floor 2.5\r\nP=4.2 stories\r\n") + "--b--\r\n"},
		{Name: "gml:pos and a vCard sibling", Fn: "split", CT: mixed, Body: mp("b", "application/sdp", sdp) + mp("b", "application/pidf+xml", "<gml:pos>42.5 -71.2</gml:pos>") + mp("b", "text/vcard", "BEGIN:VCARD\r\nVERSION:4.0\r\nTEL:+1-555-0100\r\nADR:;;10 Main St;Town;MA;01234;US\r\nEND:VCARD") + "--b--\r\n"},
		{Name: "a real IPv4 address at the start of a line", Fn: "split", CT: mixed, Body: mp("b", "application/sdp", sdp) + mp("b", "text/plain", "o=- 1 1 10.0.0.9\r\n") + "--b--\r\n"},
		{Name: "a real IPv6 address at the start of a line", Fn: "split", CT: mixed, Body: mp("b", "application/sdp", sdp) + mp("b", "text/plain", "x=fe80::1\r\n") + "--b--\r\n"},
		// an encoded part is refused wherever it is in the body, whether or not the structure reader gets as far as its header
		{Name: "fold between the header name and the colon", Fn: "split", CT: mixed, Body: mp("b", "application/sdp", sdp) + "--b\r\nContent-Type: text/plain\r\nContent-Transfer-Encoding\r\n\t: base64\r\n\r\nxx\r\n--b--\r\n", Refuse: true},
		{Name: "a comment before the encoding", Fn: "split", CT: mixed, Body: mp("b", "application/sdp", sdp) + "--b\r\nContent-Type: text/plain\r\nContent-Transfer-Encoding: (x) base64\r\n\r\nxx\r\n--b--\r\n", Refuse: true},
		{Name: "a quoted encoding", Fn: "split", CT: mixed, Body: mp("b", "application/sdp", sdp) + "--b\r\nContent-Type: text/plain\r\nContent-Transfer-Encoding: \"base64\"\r\n\r\nxx\r\n--b--\r\n", Refuse: true},
		{Name: "17 parts, the last one folded before the colon", Fn: "split", CT: mixed, Body: mp("b", "application/sdp", sdp) + strings.Repeat(mp("b", "text/plain", "x"), 15) + "--b\r\nContent-Type: text/plain\r\nContent-Transfer-Encoding\r\n\t: base64\r\n\r\nxx\r\n--b--\r\n", Refuse: true},
		{Name: "17 parts, the last one with a comment before the encoding", Fn: "split", CT: mixed, Body: mp("b", "application/sdp", sdp) + strings.Repeat(mp("b", "text/plain", "x"), 15) + "--b\r\nContent-Type: text/plain\r\nContent-Transfer-Encoding: (x) base64\r\n\r\nxx\r\n--b--\r\n", Refuse: true},
		{Name: "a part with a header line that is rejected, then an encoded part", Fn: "split", CT: mixed, Body: mp("b", "application/sdp", sdp) + "--b\r\nX Bad: y\r\n\r\nz\r\n--b\r\nContent-Type: text/plain\r\nContent-Transfer-Encoding: base64\r\n\r\nxx\r\n--b--\r\n", Refuse: true},
		{Name: "an encoded part four levels down", Fn: "split", CT: mixed, Body: mp("b", "application/sdp", sdp) + mp("b", "multipart/mixed;boundary=d2", mp("d2", "multipart/mixed;boundary=d3", mp("d3", "multipart/mixed;boundary=d4", "--d4\r\nContent-Type: text/plain\r\nContent-Transfer-Encoding: base64\r\n\r\nxx\r\n--d4--")+"--d3--")+"--d2--") + "--b--\r\n", Refuse: true},
		{Name: "a repeated Content-Transfer-Encoding, the last one benign", Fn: "split", CT: mixed, Body: mp("b", "application/sdp", sdp) + "--b\r\nContent-Type: text/plain\r\nContent-Transfer-Encoding: x-uuencode\r\nContent-Transfer-Encoding: 7bit\r\n\r\nxx\r\n--b--\r\n", Refuse: true},
		{Name: "a part saying 7bit, 8bit, binary and identity", Fn: "split", CT: mixed, Body: mp("b", "application/sdp", sdp) + "--b\r\nContent-Type: text/plain\r\nContent-Transfer-Encoding: 7bit\r\n\r\nxx\r\n--b\r\nContent-Type: text/plain\r\nContent-Transfer-Encoding: (c) 8BIT\r\nContent-Encoding: identity\r\n\r\nyy\r\n--b--\r\n"},
		{Name: "text that mentions the header in a sentence", Fn: "split", CT: mixed, Body: mp("b", "application/sdp", sdp) + mp("b", "text/plain", "the Content-Transfer-Encoding: base64 header was set by the phone") + "--b--\r\n"},
		{Name: "a hexadecimal address in a sibling line", Fn: "split", CT: mixed, Body: mp("b", "application/sdp", sdp) + mp("b", "text/plain", "x=0x0a000001\r\n") + "--b--\r\n"},
		{Name: "a three-group address in a sibling line", Fn: "split", CT: mixed, Body: mp("b", "application/sdp", sdp) + mp("b", "text/plain", "x=10.0.5\r\n") + "--b--\r\n"},
		{Name: "a time, a floor and a phone number are not addresses", Fn: "split", CT: mixed, Body: mp("b", "application/sdp", sdp) + mp("b", "text/plain", "T=12:30:05 floor 2.5\r\nP=5551234567\r\nN=0x1F\r\n") + "--b--\r\n"},
		{Name: "post: host-name candidate in a sibling", Fn: "post", CT: mixed, Body: mp("b", "application/sdp", sdpP) + mp("b", "text/plain", cand) + "--b--\r\n"},
		{Name: "post: mDNS candidate in a sibling", Fn: "post", CT: mixed, Body: mp("b", "text/plain", mdns) + mp("b", "application/sdp", sdpP) + "--b--\r\n"},
		{Name: "post: a candidate in the SDP itself", Fn: "post", CT: "application/sdp", Body: sdpP + cand, Refuse: true},
		// only what is inside a part that is not the SDP crosses unread: the SDP, the preamble, the epilogue and the part headers are read as before
		{Name: "handed over, a connection line in a sibling", Fn: "split", CT: "multipart/alternative;boundary=b", Body: mp("b", "text/plain", "c=IN IP4 192.0.2.77\r\n"+cand) + mp("b", "application/sdp", sdp) + "--b--\r\n", Refuse: true},
		{Name: "handed over, a connection line in the preamble", Fn: "split", CT: "multipart/alternative;boundary=b", Body: "c=IN IP4 192.0.2.77\r\n" + mp("b", "text/plain", "x") + mp("b", "application/sdp", sdp) + "--b--\r\n", Refuse: true},
		{Name: "nested, a candidate in a sibling of the inner multipart", Fn: "split", CT: mixed, Body: mp("b", "multipart/alternative;boundary=d2", mp("d2", "text/plain", cand)+mp("d2", "application/sdp", sdp)+"--d2--") + "--b--\r\n"},
		// a delimiter that another reader could see (after a lone carriage return) may start a part nobody located: that content is read
		{Name: "a sibling that hides a delimiter behind a lone carriage return", Fn: "split", CT: mixed, Body: mp("b", "application/sdp", sdp) + mp("b", "text/plain", "x\r--b\rContent-Type: application/sdp\r\rc=IN IP4 192.0.2.77") + "--b--\r\n", Refuse: true},
		{Name: "two SDP parts, a candidate in a sibling", Fn: "post", CT: mixed, Body: mp("b", "application/sdp", sdpP) + mp("b", "application/sdp", sdpP) + mp("b", "text/plain", cand) + "--b--\r\n", Refuse: true},
		{Name: "post: a connection line and an msrp URI in a sibling", Fn: "post", CT: mixed, Body: mp("b", "application/sdp", sdpP) + mp("b", "text/plain", "c=IN IP4 192.0.2.77\r\nmsrp://10.0.0.9:7/a;tcp\r\n") + "--b--\r\n", Refuse: true},
		{Name: "post: an address in the SDP that the relay did not write", Fn: "post", CT: mixed, Body: mp("b", "application/sdp", sdp) + pidf + "--b--\r\n", Refuse: true},
		{Name: "post: a connection line in the epilogue", Fn: "post", CT: mixed, Body: mp("b", "application/sdp", sdpP) + pidf + "--b--\r\nc=IN IP4 192.0.2.77\r\n", Refuse: true},
		{Name: "post: an a=ssrc cname in a sibling is not the relay's concern", Fn: "post", CT: mixed, Body: mp("b", "application/sdp", sdpP) + mp("b", "text/plain", "a=ssrc:1 cname:u@10.0.0.9\r\n") + "--b--\r\n"},
		// another reader may split the body differently and take such a part for the SDP (multipart/related start=, padded or bare-LF delimiters, trimmed
		// delimiter lines): a part with a connection line is not left unread, so media cannot go round the relay
		{Name: "post: related with start= naming a text part that is an SDP", Fn: "post", CT: `multipart/related;boundary=b;type="application/sdp";start="<h>"`, Body: mp("b", "application/sdp", sdpP) + mp("b", "text/plain", "v=0 \r\n"+sdp) + "--b--\r\n", Refuse: true},
		{Name: "post: a padded delimiter before a connection line", Fn: "post", CT: mixed, Body: mp("b", "application/sdp", sdpP) + "--b\t\r\nContent-Type: text/plain\r\n\r\nc=IN IP4 10.0.0.9\r\n--b--\r\n", Refuse: true},
		{Name: "post: a hidden SDP after an indented delimiter", Fn: "post", CT: mixed, Body: mp("b", "text/plain", "note\r\n --b\r\nContent-Type: application /sdp\r\n\r\n"+sdp) + mp("b", "application/sdp", sdpP) + "--b--\r\n", Refuse: true},
		{Name: "post: a second boundary hidden in a parameter", Fn: "post", CT: `multipart/mixed;x="1;boundary=c";boundary=b`, Body: mp("b", "application/sdp", sdpP) + mp("b", "text/plain", "--c\r\n\r\n"+sdp) + "--b--\r\n", Refuse: true},
		{Name: "post: an rtcp address in a part", Fn: "post", CT: mixed, Body: mp("b", "application/sdp", sdpP) + mp("b", "text/plain", "a=rtcp:4001 IN IP4 10.0.0.9\r\n") + "--b--\r\n", Refuse: true},
		{Name: "post: free-text addresses and a candidate in a part", Fn: "post", CT: mixed, Body: mp("b", "application/sdp", sdpP) + mp("b", "text/plain", "caller PBX 10.0.0.9\r\n"+cand) + "--b--\r\n"},
		// a media section needs no connection line to name another place for the media: an MSRP path, ICE candidates
		{Name: "post: an MSRP section in a part", Fn: "post", CT: mixed, Body: mp("b", "application/sdp", sdpP) + "--b\t\r\nContent-Type: text/plain\r\n\r\nm=message 2855 TCP/MSRP *\r\na=path:msrp://10.0.0.9:2855/s;tcp\r\n--b--\r\n", Refuse: true},
		{Name: "post: a media section with ICE candidates in a part", Fn: "post", CT: mixed, Body: mp("b", "application/sdp", sdpP) + mp("b", "text/plain", "m=audio 4000 RTP/AVP 0\r\na=ice-ufrag:abcd\r\n"+cand) + "--b--\r\n", Refuse: true},
		{Name: "post: PIDF-LO siblings with no address line", Fn: "post", CT: mixed, Body: mp("b", "application/sdp", sdpP) + pidf + ecd + "--b--\r\n"},
	}
	dir := t.TempDir()
	b, _ := json.Marshal(cases)
	for name, content := range map[string]string{"egress.js": egressJS(config.Config{RTPEngine: config.RTPEngine{MediaAddresses: []string{"192.0.2.1"}}}), "cases.json": string(b), "driver.js": mpSplitDriver} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	out, err := exec.CommandContext(context.Background(), node, filepath.Join(dir, "driver.js"), filepath.Join(dir, "egress.js"), filepath.Join(dir, "cases.json")).CombinedOutput() //nolint:gosec // runs the generated script on test data
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	var got []struct {
		Err    string `json:"err"`
		Edge   *int   `json:"edge"`
		Flat   *int   `json:"flat"`
		Egress *int   `json:"egress"`
	}
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for i, c := range cases {
		g := got[i]
		if g.Err != "" {
			t.Errorf("%s: %s", c.Name, g.Err)
			continue
		}
		var refused bool
		if c.Fn == "post" {
			refused = g.Egress != nil && *g.Egress == 1
		} else {
			refused = g.Edge != nil && *g.Edge == 1
		}
		if refused != c.Refuse {
			t.Errorf("%s: refused=%v, want %v (%s)", c.Name, refused, c.Refuse, out)
		}
	}
}

// The detection of an encoded part, tried on the cross product of what a sender can vary: the case of the header name, where the line is folded, comments and
// quotes around the value, a repeated header (the benign one first or last), and where the part is in the body (a position the structure reader reaches, one it
// gives up before, one past 16 parts, one nested deeper than it reads). Every non-plain encoding is refused, every plain one crosses.
func TestEncodedPartsAreRefusedWhereverAndHoweverTheyAreWritten(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed")
	}
	type tc struct {
		Name   string `json:"name"`
		Fn     string `json:"fn"`
		CT     string `json:"ct"`
		Body   string `json:"body"`
		Refuse bool   `json:"-"`
	}
	names := []string{"Content-Transfer-Encoding", "content-transfer-encoding", "CONTENT-TRANSFER-ENCODING", "Content-Encoding", "content-encoding"}
	forms := map[string]func(n, v string) string{
		"plain":            func(n, v string) string { return n + ": " + v + "\r\n" },
		"fold before:":     func(n, v string) string { return n + "\r\n\t: " + v + "\r\n" },
		"fold after:":      func(n, v string) string { return n + ":\r\n\t" + v + "\r\n" },
		"fold in value":    func(n, v string) string { return n + ": (c)\r\n \t" + v + "\r\n" },
		"no space":         func(n, v string) string { return n + ":" + v + "\r\n" },
		"space before:":    func(n, v string) string { return n + " : " + v + "\r\n" },
		"fold, then a tab": func(n, v string) string { return n + ":\r\n\t\r\n\t" + v + "\r\n" },
	}
	bad := []string{"base64", "(x) base64", `"base64"`, "quoted-printable", "x-uuencode", "gzip", "BASE64", "(a)(b) base64"}
	plainCTE := []string{"7bit", "8bit", "binary", "(c) 7BIT", `"8bit"`}
	plainCE := []string{"identity", "(c) Identity"}
	hdr := func(h string) string { return "Content-Type: text/plain\r\n" + h }
	type pos struct {
		name string
		body func(h string) string
	}
	sdp := mpSDP
	plainPart := mp("b", "text/plain", "x")
	positions := []pos{
		{"first", func(h string) string {
			return "--b\r\n" + hdr(h) + "\r\nxx\r\n" + mp("b", "application/sdp", sdp) + "--b--\r\n"
		}},
		{"16th", func(h string) string {
			return mp("b", "application/sdp", sdp) + strings.Repeat(plainPart, 14) + "--b\r\n" + hdr(h) + "\r\nxx\r\n--b--\r\n"
		}},
		{"17th", func(h string) string {
			return mp("b", "application/sdp", sdp) + strings.Repeat(plainPart, 15) + "--b\r\n" + hdr(h) + "\r\nxx\r\n--b--\r\n"
		}},
		{"depth 4", func(h string) string {
			return mp("b", "application/sdp", sdp) + mp("b", "multipart/mixed;boundary=d2", mp("d2", "multipart/mixed;boundary=d3", mp("d3", "multipart/mixed;boundary=d4", "--d4\r\n"+hdr(h)+"\r\nxx\r\n--d4--")+"--d3--")+"--d2--") + "--b--\r\n"
		}},
		{"after a rejected header line", func(h string) string {
			return mp("b", "application/sdp", sdp) + "--b\r\nX Bad: y\r\n\r\nz\r\n--b\r\n" + hdr(h) + "\r\nxx\r\n--b--\r\n"
		}},
		{"after a part with a blank tail", func(h string) string {
			return mp("b", "application/sdp", sdp) + "--b\r\nContent-Type: text/plain\r\n\r\ntail\r\n\r\n\r\n--b\r\n" + hdr(h) + "\r\nxx\r\n--b--\r\n"
		}},
	}
	var cases []tc
	for _, n := range names {
		plain := plainCTE
		if strings.HasPrefix(strings.ToLower(n), "content-encoding") {
			plain = plainCE
		}
		for fname, form := range forms {
			for _, p := range positions {
				for _, v := range bad {
					for layout, hs := range map[string]string{
						"alone":        form(n, v),
						"benign first": form(n, plain[0]) + form(n, v),
						"benign last":  form(n, v) + form(n, plain[0]),
						"cross":        "Content-Transfer-Encoding: 7bit\r\n" + form("Content-Encoding", "gzip"),
					} {
						cases = append(cases, tc{Name: "bad " + n + "=" + v + " / " + fname + " / " + p.name + " / " + layout, Fn: "split", CT: "multipart/mixed;boundary=b", Body: p.body(hs), Refuse: true})
					}
				}
				for _, v := range plain {
					cases = append(cases, tc{Name: "plain " + n + "=" + v + " / " + fname + " / " + p.name, Fn: "split", CT: "multipart/mixed;boundary=b", Body: p.body(form(n, v))})
				}
			}
		}
	}
	dir := t.TempDir()
	b, _ := json.Marshal(cases)
	for name, content := range map[string]string{"egress.js": egressJS(config.Config{RTPEngine: config.RTPEngine{MediaAddresses: []string{"192.0.2.1"}}}), "cases.json": string(b), "driver.js": mpSplitDriver} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	out, err := exec.CommandContext(context.Background(), node, filepath.Join(dir, "driver.js"), filepath.Join(dir, "egress.js"), filepath.Join(dir, "cases.json")).CombinedOutput() //nolint:gosec // runs the generated script on test data
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	var got []struct {
		Err  string `json:"err"`
		Edge *int   `json:"edge"`
	}
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("%v\n%.2000s", err, out)
	}
	wrong := 0
	for i, c := range cases {
		refused := got[i].Edge != nil && *got[i].Edge == 1
		if got[i].Err != "" || refused != c.Refuse {
			if wrong++; wrong <= 15 {
				t.Errorf("%s: refused=%v err=%q, want refused=%v", c.Name, refused, got[i].Err, c.Refuse)
			}
		}
	}
	if wrong > 15 {
		t.Errorf("... and %d more of %d", wrong-15, len(cases))
	}
}

// Addresses in the forms a C parser (inet_aton) reads, beside an SDP the relay reads itself.
func TestPreambleLinesWithAnAddressInAnyFormAreRefusedAndTextIsNot(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed")
	}
	type tc struct {
		Name   string `json:"name"`
		Fn     string `json:"fn"`
		CT     string `json:"ct"`
		Body   string `json:"body"`
		Refuse bool   `json:"-"`
	}
	var cases []tc
	for line, refuse := range map[string]bool{
		"x=0xa000001": true, "x=10.0x.0.1": true, "x=127.0x.1": true, "x=0x7f.0x.1": true, "x=0x10a000001": true, "x=0x0010a000001": true, "x=0012.0.0.1": true, "x=00000010.0.0.1": true, "x=10.000000.0.1": true, "x=10.0.000005": true, "x=0x00000000a.0.0.1": true,
		"x=10.0.5.": true, "x=0xa000001.": true, "x=0012.0.5": true, "x=192.168.65535": true, "s=see 10.0.5.": true,
		"s=319.555.0101": false, "s=12.09.2026": false, "s=42.3601 -71.0589": false, "s=210 5th Ave. Apt 3.": false, "s=https://example.com/a/b.c": false, "s=Floor 2.5.": false, "s=call 555.0100.": false, "x=0x00a000001": true, "x=0x0a000001": true, "x=10.0.65535": true, "x=0xa.0.5": true, "x=0xa.0xb.0xc.0xd": true, "x=10.0.5": true, "x=10.0.0.9": true, "x=fe80::1": true,
		"T=12:30:05 floor 2.5": false, "P=5551234567": false, "N=0x1F": false, "N=0xFFFF": false, "T=12:30:05": false, "V=1.2": false, "P=555-0100 ext 12": false,
	} {
		cases = append(cases, tc{Name: line, Fn: "split", CT: "multipart/mixed;boundary=b", Body: line + "\r\n" + mp("b", "application/sdp", mpSDP) + "--b--\r\n", Refuse: refuse})
	}
	dir := t.TempDir()
	b, _ := json.Marshal(cases)
	for name, content := range map[string]string{"egress.js": egressJS(config.Config{RTPEngine: config.RTPEngine{MediaAddresses: []string{"192.0.2.1"}}}), "cases.json": string(b), "driver.js": mpSplitDriver} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	out, err := exec.CommandContext(context.Background(), node, filepath.Join(dir, "driver.js"), filepath.Join(dir, "egress.js"), filepath.Join(dir, "cases.json")).CombinedOutput() //nolint:gosec // runs the generated script on test data
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	var got []struct {
		Edge *int `json:"edge"`
	}
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for i, c := range cases {
		if refused := got[i].Edge != nil && *got[i].Edge == 1; refused != c.Refuse {
			t.Errorf("%s: refused=%v, want %v", c.Name, refused, c.Refuse)
		}
	}
}

// A header at offset 0 of the body (no delimiter before it) is found: the pattern's "^" does the work, and the matrix above never starts a body that way.
func TestAnEncodingHeaderAtTheStartOfTheBodyIsFoundAndTheStartAnchorMatters(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed")
	}
	type tc struct {
		Name string `json:"name"`
		Fn   string `json:"fn"`
		CT   string `json:"ct"`
		Body string `json:"body"`
	}
	cases := []tc{
		{Name: "at offset 0", Fn: "split", CT: "multipart/mixed;boundary=b", Body: "Content-Transfer-Encoding: base64\r\n" + mp("b", "application/sdp", mpSDP) + "--b--\r\n"},
		{Name: "at offset 0, folded before the colon", Fn: "split", CT: "multipart/mixed;boundary=b", Body: "content-encoding\r\n\t: gzip\r\n" + mp("b", "application/sdp", mpSDP) + "--b--\r\n"},
	}
	run := func(script string) []bool {
		dir := t.TempDir()
		b, _ := json.Marshal(cases)
		for name, content := range map[string]string{"egress.js": script, "cases.json": string(b), "driver.js": mpSplitDriver} {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		out, err := exec.CommandContext(context.Background(), node, filepath.Join(dir, "driver.js"), filepath.Join(dir, "egress.js"), filepath.Join(dir, "cases.json")).CombinedOutput() //nolint:gosec // runs the generated script on test data
		if err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		var got []struct {
			Edge *int `json:"edge"`
		}
		if err := json.Unmarshal(out, &got); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		var r []bool
		for _, g := range got {
			r = append(r, g.Edge != nil && *g.Edge == 1)
		}
		return r
	}
	script := egressJS(config.Config{RTPEngine: config.RTPEngine{MediaAddresses: []string{"192.0.2.1"}}})
	for i, r := range run(script) {
		if !r {
			t.Errorf("%s: not refused", cases[i].Name)
		}
	}
	const anchor = "(?:^|[\\r\\n])(?:content-transfer-encoding"
	if !strings.Contains(script, anchor) {
		t.Fatalf("%q not in the script; update this test", anchor)
	}
	// mutation: without the "^" the header at offset 0 is not seen, and this test would see it
	for i, r := range run(strings.Replace(script, anchor, "(?:[\\r\\n])(?:content-transfer-encoding", 1)) {
		if r {
			t.Errorf("%s: still refused with the anchor taken out, so the test does not depend on it", cases[i].Name)
		}
	}
}
