// SPDX-License-Identifier: AGPL-3.0-only

package snmpv3

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"
)

var (
	testEngine = []byte{0x80, 0, 0x7e, 0xd9, 5, 1, 2, 3, 4, 5, 6, 7, 8}
	testStart  = time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	testFrom   = netip.MustParseAddrPort("192.0.2.10:40000")
)

const (
	sysDescr  = "1.3.6.1.2.1.1.1"
	sysUpTime = "1.3.6.1.2.1.1.3"
	ifColumn  = "1.3.6.1.2.1.2.2.1.2"
	bigColumn = "1.3.6.1.2.1.31.1.1.1.6"
)

func testTree(t testing.TB, rows int) *Tree {
	t.Helper()
	b := []VarBind{{sysUpTime + ".0", TimeTicks(4242)}, {sysDescr + ".0", String("an SBC")}}
	for i := rows; i > 0; i-- {
		b = append(b, VarBind{fmt.Sprintf("%s.%d", ifColumn, i), String(fmt.Sprintf("eth%d", i))}, VarBind{fmt.Sprintf("%s.%d", bigColumn, i), Counter64(1<<40 + uint64(i))}) //nolint:gosec // small
	}
	tr, err := NewTree([]string{sysDescr, sysUpTime, ifColumn, bigColumn}, b)
	if err != nil {
		t.Fatal(err)
	}
	return tr
}

func testAgent(t testing.TB, a Auth, boots uint32, tr *Tree) *Agent {
	t.Helper()
	ag, err := NewAgent(AgentConfig{EngineID: testEngine, Boots: boots, Start: testStart, View: func() *Tree { return tr },
		Users: []AgentUser{{Name: "nms", Auth: a, AuthPass: []byte("auth password"), PrivPass: []byte("priv password")}}})
	if err != nil {
		t.Fatal(err)
	}
	return ag
}

var keysOf sync.Map

// keyOf is localize, worked out once for each password: it hashes a megabyte, and a test that sends a thousand messages took minutes with the race detector.
func keyOf(a Auth, password, engineID []byte) []byte {
	id := fmt.Sprintf("%v %x %x", a, password, engineID)
	k, ok := keysOf.Load(id)
	if !ok {
		k, _ = keysOf.LoadOrStore(id, localize(a, password, engineID))
	}
	return bytes.Clone(k.([]byte))
}

// ask is a message of the user; change alters it before it is built.
func ask(t testing.TB, a Auth, tag byte, x, y int64, names []string, change func(*msgParams)) []byte {
	t.Helper()
	var vbs []byte
	for _, n := range names {
		o, err := encodeOID(n)
		if err != nil {
			t.Fatal(err)
		}
		vbs = append(vbs, tlv(0x30, append(tlv(0x06, o), 5, 0))...)
	}
	p := msgParams{msgID: 77, reportable: true, engineID: testEngine, boots: 3, etime: 60, user: "nms", auth: a, authKey: keyOf(a, []byte("auth password"), testEngine),
		privKey: keyOf(a, []byte("priv password"), testEngine)[:16], salt: uint64(time.Now().UnixNano()), ctxEngine: testEngine, //nolint:gosec // a test
		pdu: tlv(tag, cat(integer(99), integer(x), integer(y), tlv(0x30, vbs)))}
	if change != nil {
		change(&p)
	}
	b, err := encodeMessage(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

var testNow = testStart.Add(time.Minute)

// open reads an answer with the keys of the user.
func open(t testing.TB, a Auth, b []byte, private bool) *inbound {
	t.Helper()
	k := &keySet{auth: a, authKey: keyOf(a, []byte("auth password"), testEngine)}
	if private {
		k.privKey = keyOf(a, []byte("priv password"), testEngine)[:16]
	}
	in, err := parseMessage(b, k)
	if err != nil {
		t.Fatalf("%v: %x", err, b)
	}
	return in
}

func oids(in *inbound) string {
	var s []string
	for _, b := range in.Binds {
		s = append(s, fmt.Sprintf("%s=%x", b.OID, b.Tag))
	}
	return strings.Join(s, " ")
}

func TestTheAgentAnswersTheReadRequests(t *testing.T) {
	tr := testTree(t, 3)
	for _, a := range []Auth{SHA256, SHA384, SHA512} {
		ag := testAgent(t, a, 3, tr)
		for _, c := range []struct {
			tag   byte
			x, y  int64
			names []string
			want  string
		}{
			{pduGet, 0, 0, []string{sysDescr + ".0", bigColumn + ".2"}, sysDescr + ".0=4 " + bigColumn + ".2=46"},
			{pduGet, 0, 0, []string{sysDescr + ".1", ifColumn, "1.3.6.1.2.1.1.2.0"}, sysDescr + ".1=81 " + ifColumn + "=81 1.3.6.1.2.1.1.2.0=80"},
			{pduGetNext, 0, 0, []string{"1.3", sysDescr + ".0", ifColumn + ".3"}, sysDescr + ".0=4 " + sysUpTime + ".0=43 " + bigColumn + ".1=46"},
			{pduGetNext, 0, 0, []string{bigColumn + ".3", "2.100"}, bigColumn + ".3=82 2.100=82"},
			{pduGetBulk, 1, 2, []string{sysDescr, ifColumn + ".1", bigColumn + ".2"}, sysDescr + ".0=4 " + ifColumn + ".2=4 " + bigColumn + ".3=46 " + ifColumn + ".3=4 " + bigColumn + ".3=82"},
			{pduGetBulk, -5, 1000000, []string{bigColumn + ".1"}, bigColumn + ".2=46 " + bigColumn + ".3=46 " + bigColumn + ".3=82"},
			{pduGetBulk, 9, -1, []string{bigColumn + ".1"}, bigColumn + ".2=46"},
			{pduGet, 0, 0, nil, ""},
		} {
			in := open(t, a, ag.Handle(ask(t, a, c.tag, c.x, c.y, c.names, nil), testFrom, testNow), true)
			if got := oids(in); got != c.want || in.PDUTag != pduResponse || in.ErrStatus != 0 || in.ReqID != 99 || in.MsgID != 77 || in.Boots != 3 || in.Time != 60 || in.Flags != flagAuth|flagPriv {
				t.Errorf("%s %#x %v: %s, want %s (%+v)", a, c.tag, c.names, got, c.want, in)
			}
		}
	}
}

func TestASetIsRefused(t *testing.T) {
	ag := testAgent(t, SHA256, 3, testTree(t, 1))
	in := open(t, SHA256, ag.Handle(ask(t, SHA256, pduSet, 0, 0, []string{sysDescr + ".0"}, nil), testFrom, testNow), true)
	if in.ErrStatus != errNoAccess || in.ErrIndex != 1 || oids(in) != sysDescr+".0=5" || ag.Counters().Refused != 1 {
		t.Errorf("%+v", in)
	}
}

func TestTheReportsOfTheStandard(t *testing.T) {
	ag := testAgent(t, SHA256, 3, testTree(t, 1))
	name := []string{sysDescr + ".0"}
	plain := func(p *msgParams) { p.authKey, p.privKey = nil, nil }
	for _, c := range []struct {
		what   string
		change func(*msgParams)
		want   string
		signed bool
	}{
		{"discovery", func(p *msgParams) { plain(p); p.engineID, p.user, p.boots, p.etime = nil, "", 0, 0 }, oidUnknownEngineID, false},
		{"another engine", func(p *msgParams) { p.engineID = []byte{0x80, 1, 2, 3, 4, 5} }, oidUnknownEngineID, false},
		{"no such user", func(p *msgParams) { p.user = "root" }, oidUnknownUserName, false},
		{"nothing signed", plain, oidUnsupportedSecLevel, false},
		{"not encrypted", func(p *msgParams) { p.privKey = nil }, oidUnsupportedSecLevel, false},
		{"wrong password", func(p *msgParams) { p.authKey = keyOf(SHA256, []byte("wrong password"), testEngine) }, oidWrongDigest, false},
		{"another hash", func(p *msgParams) { p.auth, p.authKey = SHA1, keyOf(SHA1, []byte("auth password"), testEngine) }, oidWrongDigest, false},
		{"older boots", func(p *msgParams) { p.boots = 2 }, oidNotInTimeWindow, true},
		{"newer boots", func(p *msgParams) { p.boots = 4 }, oidNotInTimeWindow, true},
		{"late", func(p *msgParams) { p.etime = 60 + 151 }, oidNotInTimeWindow, true},
		{"wrong privacy password", func(p *msgParams) { p.privKey = keyOf(SHA256, []byte("wrong password"), testEngine)[:16] }, oidDecryptionError, true},
	} {
		req := ask(t, SHA256, pduGet, 0, 0, name, c.change)
		out := ag.Handle(req, testFrom, testNow)
		if out == nil {
			t.Fatalf("%s: no answer", c.what)
		}
		in := open(t, SHA256, out, false)
		if in.PDUTag != pduReport || len(in.Binds) != 1 || in.Binds[0].OID != c.want || in.Authenticated != c.signed || in.MsgID != 77 || !bytes.Equal(in.EngineID, testEngine) || in.Boots != 3 || in.Time != 60 {
			t.Errorf("%s: %+v", c.what, in)
		}
		if len(out) > 200 {
			t.Errorf("%s: a report of %d octets", c.what, len(out))
		}
		// the same when the sender wants no reports: silence
		if out := ag.Handle(ask(t, SHA256, pduGet, 0, 0, name, func(p *msgParams) { c.change(p); p.reportable = false }), testFrom, testNow); out != nil {
			t.Errorf("%s: a report nobody asked for", c.what)
		}
	}
	for what, change := range map[string]func(*msgParams){oidUnknownContexts: func(p *msgParams) { p.ctxName = "bridge1" }, oidUnknownPDUHandlers: func(p *msgParams) { p.ctxEngine = []byte{0x80, 1, 2, 3, 4} }} {
		in := open(t, SHA256, ag.Handle(ask(t, SHA256, pduGet, 0, 0, name, change), testFrom, testNow), true)
		if in.PDUTag != pduReport || in.Binds[0].OID != what || in.ReqID != 99 {
			t.Errorf("%s: %+v", what, in)
		}
	}
}

// The edges of the time window, and an engine whose count of boots has come to its end (RFC 3414, 2.3): nothing is in its window.
func TestTheTimeWindow(t *testing.T) {
	tr := testTree(t, 1)
	ag := testAgent(t, SHA256, 3, tr)
	now := testStart.Add(1000 * time.Second)
	for etime, want := range map[uint32]byte{850: pduResponse, 1150: pduResponse, 849: pduReport, 1151: pduReport} {
		in := open(t, SHA256, ag.Handle(ask(t, SHA256, pduGet, 0, 0, nil, func(p *msgParams) { p.etime = etime }), testFrom, now), want == pduResponse)
		if in.PDUTag != want {
			t.Errorf("%d: %#x", etime, in.PDUTag)
		}
	}
	last := testAgent(t, SHA256, maxInt31, tr)
	if in := open(t, SHA256, last.Handle(ask(t, SHA256, pduGet, 0, 0, nil, func(p *msgParams) { p.boots = maxInt31 }), testFrom, testNow), false); in.PDUTag != pduReport {
		t.Error("an engine at the end of its boots answers")
	}
}

func TestARecordedMessageIsNotAnsweredToSomebodyElse(t *testing.T) {
	ag := testAgent(t, SHA256, 3, testTree(t, 1))
	req := ask(t, SHA256, pduGet, 0, 0, []string{sysDescr + ".0"}, nil)
	for i := range replayTimes + 2 {
		if got, want := ag.Handle(req, testFrom, testNow) != nil, i < replayTimes; got != want {
			t.Errorf("the same message, time %d: answered %v", i+1, got)
		}
	}
	other := ask(t, SHA256, pduGet, 0, 0, []string{sysDescr + ".0"}, nil)
	ag.Handle(other, testFrom, testNow)
	for _, from := range []string{"192.0.2.10:40001", "192.0.2.11:40000"} {
		if ag.Handle(other, netip.MustParseAddrPort(from), testNow) != nil {
			t.Errorf("answered to %s", from)
		}
	}
	for i := range replayKept + 10 { // what is remembered has a limit
		ag.Handle(ask(t, SHA256, pduGet, 0, 0, nil, func(p *msgParams) { p.salt = uint64(i) }), testFrom, testNow.Add(time.Duration(i)*10*time.Millisecond)) //nolint:gosec // small
	}
	if r := &ag.users["nms"].seen; len(r.of) > replayKept || len(r.order) > replayKept {
		t.Errorf("%d messages are kept", len(r.of))
	}
}

// Nobody who is not authenticated gets much out of the agent: the reports are limited per source and in all, and each is small.
func TestTheReportsAreLimited(t *testing.T) {
	ag := testAgent(t, SHA256, 3, testTree(t, 1))
	disc := ask(t, SHA256, pduGet, 0, 0, nil, func(p *msgParams) { p.authKey, p.privKey, p.engineID, p.user = nil, nil, nil, "" })
	count := func(n int, from func(int) netip.AddrPort, now time.Time) (got int) {
		for i := range n {
			if ag.Handle(disc, from(i), now) != nil {
				got++
			}
		}
		return got
	}
	if got := count(300, func(int) netip.AddrPort { return testFrom }, testNow); got != 20 {
		t.Errorf("one source got %d reports at once", got)
	}
	if got := count(20, func(int) netip.AddrPort { return testFrom }, testNow.Add(time.Second)); got != 10 {
		t.Errorf("a second later: %d", got)
	}
	many := func(i int) netip.AddrPort {
		return netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 51, byte(i >> 8 & 0xff), byte(i & 0xff)}), 9)
	} //nolint:gosec // small
	if got := count(5000, many, testNow.Add(time.Second)); got > 100 {
		t.Errorf("many sources got %d reports at once", got)
	}
	if ag.failed.len() > maxSources || ag.reports.len() > maxSources {
		t.Error("the sources remembered have no limit")
	}
	// and the user is still answered
	if ag.Handle(ask(t, SHA256, pduGet, 0, 0, nil, nil), testFrom, testNow.Add(2*time.Second)) == nil {
		t.Error("the manager is not answered after a flood of others")
	}
	// a recorded message out of its window is answered with a signed report, a few times
	old := ask(t, SHA256, pduGet, 0, 0, nil, func(p *msgParams) { p.boots = 1 })
	n := 0
	for range 200 {
		if ag.Handle(old, testFrom, testNow.Add(10*time.Second)) != nil {
			n++
		}
	}
	if n > 20 {
		t.Errorf("%d reports to a recorded message", n)
	}
}

func TestTheAnswerFitsWhatWasAskedFor(t *testing.T) {
	ag := testAgent(t, SHA512, 3, testTree(t, 400))
	out := ag.Handle(ask(t, SHA512, pduGetBulk, 0, 1000, []string{ifColumn, bigColumn}, nil), testFrom, testNow)
	in := open(t, SHA512, out, true)
	if len(out) > bulkSize || len(in.Binds) < 30 {
		t.Errorf("%d octets with %d bindings", len(out), len(in.Binds))
	}
	small := func(p *msgParams) { p.maxSize = minMaxSize }
	if out := ag.Handle(ask(t, SHA512, pduGetBulk, 0, 1000, []string{ifColumn, bigColumn}, small), testFrom, testNow); len(out) > minMaxSize || len(open(t, SHA512, out, true).Binds) < 5 {
		t.Errorf("%d octets", len(out))
	}
	var names []string
	for i := range 60 {
		names = append(names, fmt.Sprintf("%s.%d", ifColumn, i+1))
	}
	out = ag.Handle(ask(t, SHA512, pduGet, 0, 0, names, small), testFrom, testNow)
	if in := open(t, SHA512, out, true); in.ErrStatus != errTooBig || len(in.Binds) != 0 || len(out) > minMaxSize {
		t.Errorf("%+v", in)
	}
}

func TestOtherVersionsAndDamagedMessagesAreDropped(t *testing.T) {
	ag := testAgent(t, SHA256, 3, testTree(t, 1))
	for _, h := range []string{
		"302902010104067075626c6963a01c02040000000102010002010030" + "0e300c06082b060102010101000500", // v2c, public
		"302902010004067075626c6963a01c02040000000102010002010030" + "0e300c06082b060102010101000500", // v1
	} {
		b, _ := hex.DecodeString(h)
		if ag.Handle(b, testFrom, testNow) != nil {
			t.Error("an answer to a community")
		}
	}
	if n := ag.Counters().BadVersions; n != 2 {
		t.Errorf("%d", n)
	}
	good := ask(t, SHA256, pduGet, 0, 0, []string{sysDescr + ".0"}, nil)
	for i := range good {
		if ag.Handle(good[:i], testFrom, testNow) != nil {
			t.Fatalf("an answer to the first %d octets", i)
		}
	}
	for _, b := range [][]byte{nil, append(bytes.Clone(good), 0), bytes.Repeat([]byte{0x30, 0x84, 0xff, 0xff, 0xff, 0xff}, 100), make([]byte, 65535)} {
		if ag.Handle(b, testFrom, testNow) != nil {
			t.Errorf("an answer to %.20x", b)
		}
	}
	for _, tag := range []byte{pduResponse, pduReport, pduInform, 0xa7, 0xa4} {
		if ag.Handle(ask(t, SHA256, tag, 0, 0, nil, nil), testFrom, testNow) != nil {
			t.Errorf("an answer to %#x", tag)
		}
	}
	// one changed octet anywhere never gets an answer with values
	for i := range good {
		b := bytes.Clone(good)
		b[i] ^= 0x40
		now := testNow.Add(time.Duration(i) * time.Second / 5)
		if out := ag.Handle(b, testFrom, now); out != nil && open(t, SHA256, out, false).PDUTag != pduReport {
			t.Fatalf("octet %d changed: an answer", i)
		}
	}
}

func TestAnAgentIsMadeStrictly(t *testing.T) {
	view := func() *Tree { return nil }
	u := func() []AgentUser { return []AgentUser{{"a", SHA256, []byte("12345678"), []byte("87654321")}} }
	for what, c := range map[string]AgentConfig{
		"no engine": {Boots: 1, Users: u(), View: view}, "no boots": {EngineID: testEngine, Users: u(), View: view},
		"twice": {EngineID: testEngine, Boots: 1, Users: append(u(), u()...), View: view}, "no view": {EngineID: testEngine, Boots: 1, Users: u()},
		"no privacy": {EngineID: testEngine, Boots: 1, Users: []AgentUser{{"a", SHA256, []byte("12345678"), nil}}, View: view},
		"md5":        {EngineID: testEngine, Boots: 1, Users: []AgentUser{{"a", "md5", []byte("12345678"), []byte("87654321")}}, View: view},
	} {
		if _, err := NewAgent(c); err == nil {
			t.Errorf("%s was taken", what)
		}
	}
	for what, b := range map[string][]VarBind{"twice": {{sysDescr + ".0", String("")}, {sysDescr + ".0", String("")}}, "no object": {{"1.3.6.1.9.0", String("")}}} {
		if _, err := NewTree([]string{sysDescr}, b); err == nil {
			t.Errorf("a tree: %s was taken", what)
		}
	}
}

// Whatever comes in, the agent neither fails nor answers with a value.
func FuzzTheAgent(f *testing.F) {
	tr := testTree(f, 2)
	good := ask(f, SHA256, pduGet, 0, 0, []string{sysDescr + ".0"}, func(p *msgParams) { p.salt = 1 })
	f.Add(good)
	f.Add(ask(f, SHA256, pduGet, 0, 0, nil, func(p *msgParams) { p.authKey, p.privKey, p.engineID, p.user = nil, nil, nil, "" }))
	f.Add([]byte{0x30, 0x84, 0, 0, 0, 1, 2})
	ag := testAgent(f, SHA256, 3, tr)
	f.Fuzz(func(t *testing.T, b []byte) {
		ag.failed, ag.reports, ag.all, ag.digests = sources{}, sources{}, bucket{}, bucket{} // the limits would drop all but the first
		ag.users["nms"].messages, ag.users["nms"].signed = bucket{}, bucket{}
		out := ag.Handle(b, testFrom, testNow)
		if out == nil {
			return
		}
		if len(out) > bulkSize {
			t.Fatalf("%d octets", len(out))
		}
		k := &keySet{auth: SHA256, authKey: ag.users["nms"].authKey}
		if in, err := parseMessage(out, k); err == nil && in.PDUTag == pduResponse && !bytes.Equal(b, good) {
			t.Fatalf("an answer to %x", b)
		}
	})
}

// The part inside the encryption, which only somebody who has the keys can send.
func FuzzTheScopedPDU(f *testing.F) {
	tr := testTree(f, 5)
	ag := testAgent(f, SHA256, 3, tr)
	for _, tag := range []byte{pduGet, pduGetNext, pduGetBulk, pduSet} {
		f.Add(tlv(0x30, cat(tlv(0x04, testEngine), tlv(0x04, nil), tlv(tag, cat(integer(1), integer(0), integer(50), tlv(0x30, tlv(0x30, append(tlv(0x06, []byte{0x2b, 6, 1}), 5, 0))))))))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		r := reader{b: b, end: len(b)}
		q, err := readScoped(&r)
		if err != nil {
			return
		}
		if len(q.names) > maxBinds {
			t.Fatalf("%d names", len(q.names))
		}
		for _, n := range q.names {
			if back, err := ParseName(n.String()); err != nil || n.String() != back.String() {
				t.Fatalf("%v %v", n, err)
			}
		}
		if q.tag == pduResponse || q.tag == pduReport {
			return
		}
		if out := ag.serve(message{maxSize: 65507, user: []byte("nms")}, q, ag.users["nms"].agentUser, testNow); len(out) > MaxRequest+200 && q.tag == pduSet || len(out) > answerSize {
			t.Fatalf("%d octets", len(out))
		}
	})
}

// net-snmp, where the machine has it, walks the agent. (An old one knows SHA-1 only: the configuration of the SBC does not offer that, the engine takes it.)
func TestNetSNMPWalksTheAgent(t *testing.T) {
	prog, err := exec.LookPath("snmpbulkwalk")
	if err != nil {
		t.Skip("no net-snmp on this machine")
	}
	pc, err := (&net.ListenConfig{}).ListenPacket(t.Context(), "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pc.Close() }()
	tr := testTree(t, 60)
	ag, err := NewAgent(AgentConfig{EngineID: testEngine, Boots: 9, Start: time.Now().Add(-1000 * time.Second), View: func() *Tree { return tr },
		Users: []AgentUser{{Name: "nms", Auth: SHA1, AuthPass: []byte("auth password"), PrivPass: []byte("priv password")}}})
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if out := ag.Handle(buf[:n], from.(*net.UDPAddr).AddrPort(), time.Now()); out != nil { //nolint:forcetypeassert // a UDP socket
				_, _ = pc.WriteTo(out, from)
			}
		}
	}()
	args := []string{"-v3", "-l", "authPriv", "-u", "nms", "-a", "SHA", "-A", "auth password", "-x", "AES", "-X", "priv password", "-On", "-r", "1", "-t", "2", "-m", "", pc.LocalAddr().String()}
	out, err := exec.CommandContext(t.Context(), prog, append(args, ".1.3.6.1.2.1")...).CombinedOutput() //nolint:gosec // a test
	if err != nil || strings.Count(string(out), " = ") < 122 || !strings.Contains(string(out), "."+bigColumn+".60 = Counter64: 1099511627836") || !strings.Contains(string(out), `"an SBC"`) {
		t.Fatalf("%v\n%.2000s", err, out)
	}
	set, err := exec.CommandContext(t.Context(), "snmpset", append(args, "."+sysDescr+".0", "s", "x")...).CombinedOutput() //nolint:gosec // a test
	if err == nil || !strings.Contains(string(set), "noAccess") {
		t.Errorf("a set: %v %s", err, set)
	}
}
