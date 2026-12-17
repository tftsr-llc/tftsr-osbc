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

const msgRelayDriver = `
var fs = require("fs"), vm = require("vm");
global.KSR = { log: function () {}, pv: { get: function () { return null; }, seti: function () {}, sets: function () {} } };
vm.runInThisContext(fs.readFileSync(process.argv[2], "utf8"));
console.log(JSON.stringify(JSON.parse(fs.readFileSync(process.argv[3], "utf8")).map(function (c) {
  var r = msgCutBody(c.body, "application/sdp"), section = msgRelayed(c.reply);
  var out = { doc: r.doc, fp: r.fp, section: section === null ? "" : section, back: "" };
  if (section !== null) { out.back = msgSpliceBody(r.body, "application/sdp", r.at, section); }
  return out;
})));
`

// What the relay is given is a description of the one message stream and nothing else; what it answers takes that stream's place in the other side's
// description, with the relay's address on the stream itself (the session's own address stays the media relay's).
func TestTheStreamGoesToTheRelayAloneAndItsAnswerTakesThePlace(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed")
	}
	const (
		relayHead = "v=0\r\no=- 1 1 IN IP4 203.0.113.9\r\ns=-\r\nc=IN IP4 203.0.113.9\r\nt=0 0\r\n"
		relayM    = "m=message 2855 TCP/MSRP *\r\n"
		relayA    = "a=accept-types:text/plain\r\na=path:msrp://203.0.113.9:2855/x;tcp\r\na=setup:active\r\n"
		section   = relayM + "c=IN IP4 203.0.113.9\r\n" + relayA
		attrs     = "a=accept-types:text/plain\r\na=path:msrp://10.0.0.5:40001/a;tcp\r\na=setup:active\r\n"
		doc       = "v=0\r\no=- 1 1 IN IP4 10.0.0.5\r\ns=-\r\nc=IN IP4 10.0.0.5\r\nt=0 0\r\nm=message 40001 TCP/MSRP *\r\n" + attrs
		fp        = "40001 msrp://10.0.0.5:40001/a;tcp"
		reply     = relayHead + relayM + relayA
	)
	own := "m=message 40001 TCP/MSRP *\r\ni=text\r\nc=IN IP4 10.0.0.7\r\nb=AS:1\r\n" + attrs
	ownDoc := "v=0\r\no=- 1 1 IN IP4 10.0.0.5\r\ns=-\r\nc=IN IP4 10.0.0.7\r\nt=0 0\r\nm=message 40001 TCP/MSRP *\r\n" + attrs
	lf := "v=0\no=- 1 1 IN IP4 10.0.0.5\ns=-\nc=IN IP4 10.0.0.5\nt=0 0\nm=audio 40000 RTP/AVP 0\nm=message 40001 TCP/MSRP *\na=accept-types:text/plain\na=path:msrp://10.0.0.5:40001/a;tcp\na=setup:active\n"
	cases := []struct {
		name, body, reply         string
		doc, fp, section, spliced string
	}{
		{"one stream", msgHead + msgAudio + msgText, reply, doc, fp, section, msgHead + msgAudio + section},
		{"the stream's own connection line", msgHead + msgAudio + own, reply, ownDoc, fp, section, msgHead + msgAudio + section},
		{"LF line ends", lf, reply, doc, fp, section, "v=0\no=- 1 1 IN IP4 10.0.0.5\ns=-\nc=IN IP4 10.0.0.5\nt=0 0\nm=audio 40000 RTP/AVP 0\n" + strings.ReplaceAll(section, "\r\n", "\n")},
		{"two message streams: no description", msgHead + msgText + msgAudio + msgText, reply, "", fp, section, msgHead + section + msgAudio + "m=message 0 TCP/MSRP *\r\nc=IN IP4 0.0.0.0\r\n"},
		{"a stream the sender declined", msgHead + msgAudio + "m=message 0 TCP/MSRP *\r\n", "", "", "0 ", "", ""},
		{"a stream too long for the relay", msgHead + msgAudio + msgText + strings.Repeat("a=x:"+strings.Repeat("y", 200)+"\r\n", 50), reply, "", fp, section, msgHead + msgAudio + section},
		{"a reply with no stream", msgHead + msgAudio + msgText, relayHead, doc, fp, "", ""},
		{"a reply with two streams", msgHead + msgAudio + msgText, reply + relayM, doc, fp, "", ""},
		{"a reply with a media stream", msgHead + msgAudio + msgText, reply + "m=audio 9 RTP/AVP 0\r\n", doc, fp, "", ""},
	}
	var in []map[string]string
	for _, c := range cases {
		in = append(in, map[string]string{"body": c.body, "reply": c.reply})
	}
	b, _ := json.Marshal(in)
	dir := t.TempDir()
	script := egressJS(config.Config{RTPEngine: config.RTPEngine{MediaAddresses: []string{"192.0.2.1"}}})
	for name, content := range map[string]string{"egress.js": script, "cases.json": string(b), "driver.js": msgRelayDriver} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	out, err := exec.CommandContext(context.Background(), node, filepath.Join(dir, "driver.js"), filepath.Join(dir, "egress.js"), filepath.Join(dir, "cases.json")).CombinedOutput() //nolint:gosec // runs the generated script on test data
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	var got []struct {
		Doc     string `json:"doc"`
		FP      string `json:"fp"`
		Section string `json:"section"`
		Back    string `json:"back"`
	}
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for i, c := range cases {
		g := got[i]
		if g.Doc != c.doc || g.FP != c.fp || g.Section != c.section || g.Back != c.spliced {
			t.Errorf("%s:\ndoc %q\nfp %q\nsection %q\nback %q", c.name, g.Doc, g.FP, g.Section, g.Back)
		}
	}
}

// Text beside audio is never a reason to refuse, delay past the relay's wait or drop what the audio needs: the relay is asked only about a description that was
// carried, and nothing on that way replies, drops or ends the script.
func TestRelayingTheTextOfAnAudioCallNeverCostsTheAudio(t *testing.T) {
	f := msrpFiles(t, msrpRenderConfig())
	all := f["kamailio.cfg"] + f["routes.cfg"]
	for _, name := range []string{"MSRP_MIX", "MSRP_TRY", "MSRP_MIX_REPLY", "MSRP_SECTION"} {
		body := scriptRoute(t, f, name)
		for _, banned := range []string{"sl_send_reply", "send_reply", "t_reply", "exit;", "drop;", "set_body", "rtpengine"} {
			if strings.Contains(body, banned) {
				t.Errorf("%s has %q", name, banned)
			}
		}
	}
	for _, name := range []string{"route[RELAY] {", "onreply_route[MEDIA_REPLY] {"} {
		body := block(t, all, name)
		mix := strings.Index(body, "route(MSRP_MIX")
		if mix < 0 || mix < strings.Index(body, "if ($var(mediaok) == 1) {") || mix > strings.Index(body, "route(MSG_SPLICE);") {
			t.Errorf("%s: relayed at %d", name, mix)
		}
	}
	// a changed stream ends the text once the offer's audio was carried, and refuses nothing
	mix := scriptRoute(t, f, "MSRP_MIX")
	for _, want := range []string{"$var(msgfp) != $dlg_var(mix_c)", "$var(msgfp) != $dlg_var(mix_t)", "$dlg_var(mix_pend) = $var(msgfrom) + \":\" + $cs;"} {
		if !strings.Contains(mix, want) {
			t.Errorf("no %q in route[MSRP_MIX]", want)
		}
	}
	// the text ends when the other offer is accepted, and a session ended meanwhile is given to nobody
	replies := scriptRoute(t, f, "MSRP_MIX_REPLY")
	pend, end := strings.Index(replies, "$dlg_var(mix_pend)"), strings.Index(replies, "route(MSRP_END);")
	if pend < 0 || end < pend || !strings.Contains(replies, `$var(msgsec) != "" && $dlg_var(msrp_mix) == "1"`) {
		t.Errorf("pending at %d, ended at %d", pend, end)
	}
	// a relay that did not answer is not asked again for a while
	try := scriptRoute(t, f, "MSRP_TRY")
	skip, query := strings.Index(try, "$sht(msrpdown=>relay) != $null"), strings.Index(try, "http_client_query")
	if skip < 0 || skip > query || !strings.Contains(try[query:], "$var(mrc) < 100") || !strings.Contains(all, "msrpdown=>size=2;autoexpire=10;") {
		t.Errorf("skip at %d, query at %d", skip, query)
	}
	// every query is left out while the relay is down, and marks it down when it gets no answer
	for _, name := range []string{"MSRP_MIX_REPLY", "MSRP_END"} {
		body := scriptRoute(t, f, name)
		skip, query := strings.Index(body, "$sht(msrpdown=>relay) != $null"), strings.Index(body, "http_client_query")
		if skip < 0 || skip > query || !strings.Contains(body[query:], "$sht(msrpdown=>relay) = 1;") {
			t.Errorf("%s: skip at %d, query at %d", name, skip, query)
		}
	}
	// one reply at a time asks for the answer; only the tag it came from, with the same stream, is given it
	answer := scriptRoute(t, f, "MSRP_MIX_REPLY")
	lock, query, unlock := strings.Index(answer, "sht_lock("), strings.Index(answer, "http_client_query"), strings.LastIndex(answer, "sht_unlock(")
	if lock < 0 || lock > query || unlock < query {
		t.Errorf("locked at %d, asked at %d, released at %d", lock, query, unlock)
	}
	for _, want := range []string{"$tt != $dlg_var(mix_tt)", "$var(msgfp) != $dlg_var(mix_t)", "$var(msgfp) != $dlg_var(mix_c)"} {
		if !strings.Contains(answer, want) {
			t.Errorf("no %q", want)
		}
	}
	without := emergencyConfig()
	g := msrpFiles(t, without)
	if s := g["kamailio.cfg"] + g["routes.cfg"]; strings.Contains(s, "MSRP_") {
		t.Error("the script has MSRP code without the section")
	}
}

// A moved call whose places are gone is sent the body without the old trunk's stream, never the old one.
func TestTheStreamOfTheTrunkLeftIsNeverSentOn(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed")
	}
	dir := t.TempDir()
	script := egressJS(config.Config{RTPEngine: config.RTPEngine{MediaAddresses: []string{"192.0.2.1"}}})
	driver := `
var fs = require("fs"), vm = require("vm");
global.KSR = { log: function () {}, pv: { get: function () { return null; }, seti: function () {}, sets: function () {} } };
vm.runInThisContext(fs.readFileSync(process.argv[2], "utf8"));
console.log(JSON.stringify(["", "bad"].map(function (at) {
  return msgReplaceBody(fs.readFileSync(process.argv[3], "utf8"), "application/sdp", at, "m=message 2 TCP/MSRP *\r\n");
})));
`
	for name, content := range map[string]string{"egress.js": script, "body": msgHead + msgAudio + msgText, "driver.js": driver} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	out, err := exec.CommandContext(context.Background(), node, filepath.Join(dir, "driver.js"), filepath.Join(dir, "egress.js"), filepath.Join(dir, "body")).CombinedOutput() //nolint:gosec // runs the generated script on test data
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	var got []string
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if want := msgHead + msgAudio; len(got) != 2 || got[0] != want || got[1] != want {
		t.Errorf("%q", got)
	}
}
