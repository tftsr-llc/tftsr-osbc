// SPDX-License-Identifier: AGPL-3.0-only

package snmpv3

import (
	"crypto/hmac"
	"net/netip"
	"testing"
	"time"
)

// goodAsk is a new request of the user at now.
func goodAsk(t *testing.T, ag *Agent, now time.Time, change func(*msgParams)) []byte {
	t.Helper()
	return ask(t, SHA256, pduGet, 0, 0, nil, func(p *msgParams) {
		p.etime = ag.Time(now)
		if change != nil {
			change(p)
		}
	})
}

var discovery = func(p *msgParams) { p.authKey, p.privKey, p.engineID, p.user = nil, nil, nil, "" }

// Somebody who can send with the address of the monitoring system cannot lock it out: what it signs is answered whatever else comes from its address.
func TestAFloodWithTheAddressOfTheManagerDoesNotLockItOut(t *testing.T) {
	wrong := func(p *msgParams) { p.authKey = localize(SHA256, []byte("another password"), testEngine) }
	for name, junk := range map[string][]byte{
		"damaged":          {0x30, 0},
		"wrong password":   ask(t, SHA256, pduGet, 0, 0, nil, wrong),
		"unknown user":     ask(t, SHA256, pduGet, 0, 0, nil, func(p *msgParams) { p.user = "someone" }),
		"discovery":        ask(t, SHA256, pduGet, 0, 0, nil, discovery),
		"no authorization": ask(t, SHA256, pduGet, 0, 0, nil, func(p *msgParams) { p.authKey, p.privKey = nil, nil }),
	} {
		ag := testAgent(t, SHA256, 3, testTree(t, 1))
		for ms := range 5000 {
			now := testNow.Add(time.Duration(ms) * time.Millisecond)
			ag.Handle(junk, testFrom, now)
			ag.Handle(junk, testFrom, now)
			if ms%500 != 499 {
				continue
			}
			if ag.Handle(goodAsk(t, ag, now, nil), testFrom, now) == nil {
				t.Fatalf("%s: not answered after %d ms", name, ms)
			}
			// the time of the engine, which a manager needs after a restart of the agent
			if ag.Handle(goodAsk(t, ag, now, func(p *msgParams) { p.boots = 2 }), testFrom, now) == nil {
				t.Fatalf("%s: the time is not told after %d ms", name, ms)
			}
		}
		if c := ag.Counters(); c.Limited < 4000 {
			t.Errorf("%s: only %d of 10000 are over the limit", name, c.Limited)
		}
	}
}

// Sources that nobody authenticated do not push out the one that asks: when the table is full the oldest goes.
func TestMoreSourcesThanAreRememberedDoNotLockANewOneOut(t *testing.T) {
	ag := testAgent(t, SHA256, 3, testTree(t, 1))
	disc := ask(t, SHA256, pduGet, 0, 0, nil, discovery)
	for i := range 3 * maxSources {
		from := netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 51, byte(i >> 8), byte(i)}), 9) //nolint:gosec // cut to an octet
		ag.Handle([]byte{0x30, 0}, from, testNow.Add(time.Duration(i)*time.Millisecond))
	}
	now := testNow.Add(4 * time.Second)
	if ag.Handle(disc, testFrom, now) == nil {
		t.Error("a new source gets no report")
	}
	if ag.Handle(goodAsk(t, ag, now, nil), testFrom, now) == nil {
		t.Error("a new source is not answered")
	}
	if ag.failed.len() > maxSources || ag.reports.len() > maxSources {
		t.Errorf("%d and %d sources are kept", ag.failed.len(), ag.reports.len())
	}
}

func TestTheSourceThatWasNotHeardForLongestIsForgotten(t *testing.T) {
	var s sources
	r := rate{perSecond: 1, burst: 1}
	addr := func(i int) netip.Addr { return netip.AddrFrom4([4]byte{10, 0, byte(i >> 8), byte(i)}) } //nolint:gosec // cut to an octet
	for i := range maxSources {
		if !s.take(addr(i), r, testNow) {
			t.Fatal(i)
		}
	}
	if s.take(addr(0), r, testNow) { // heard again, and over its limit
		t.Error("the limit does not hold")
	}
	s.take(addr(maxSources), r, testNow) // in the place of 1
	if s.take(addr(0), r, testNow) {
		t.Error("the one that was just heard is forgotten")
	}
	if !s.take(addr(1), r, testNow) || s.len() != maxSources {
		t.Errorf("the oldest is kept, %d sources", s.len())
	}
}

// A user has a limit too, and one user's does not touch another's.
func TestAUserHasALimit(t *testing.T) {
	tr := testTree(t, 1)
	ag, err := NewAgent(AgentConfig{EngineID: testEngine, Boots: 3, Start: testStart, View: func() *Tree { return tr }, Users: []AgentUser{
		{Name: "nms", Auth: SHA256, AuthPass: []byte("auth password"), PrivPass: []byte("priv password")}, {Name: "two", Auth: SHA256, AuthPass: []byte("auth password"), PrivPass: []byte("priv password")}}})
	if err != nil {
		t.Fatal(err)
	}
	send := func(user string, n int, now time.Time, change func(*msgParams)) (got int) {
		for range n {
			b := goodAsk(t, ag, now, func(p *msgParams) {
				p.user = user
				if change != nil {
					change(p)
				}
			})
			if ag.Handle(b, testFrom, now) != nil {
				got++
			}
		}
		return got
	}
	if got := send("nms", 1200, testNow, nil); got != 1000 {
		t.Errorf("%d answers at once", got)
	}
	if c := ag.Counters(); c.Limited != 200 || c.Malformed+c.Replayed+c.WrongDigests != 0 {
		t.Errorf("%+v", c)
	}
	if got := send("two", 10, testNow, nil); got != 10 {
		t.Errorf("the other user: %d", got)
	}
	old := func(p *msgParams) { p.boots = 2 }
	if got := send("nms", 50, testNow, old); got != 20 {
		t.Errorf("%d signed reports at once", got)
	}
	if got := send("two", 5, testNow, old); got != 5 {
		t.Errorf("the other user: %d signed reports", got)
	}
	if got := send("nms", 50, testNow.Add(time.Second), old); got != 10 {
		t.Errorf("%d signed reports a second later", got)
	}
}

// A message recorded long ago is signed well, but anybody can send it again: it does not use up the reports of the user.
func TestARecordedOldMessageDoesNotUseUpTheReports(t *testing.T) {
	ag := testAgent(t, SHA256, 3, testTree(t, 1))
	old := goodAsk(t, ag, testNow, func(p *msgParams) { p.boots = 1 })
	n := 0
	for range 500 {
		if ag.Handle(old, testFrom, testNow) != nil {
			n++
		}
	}
	if n > replayTimes {
		t.Errorf("%d reports to one recorded message", n)
	}
	if ag.Handle(goodAsk(t, ag, testNow, func(p *msgParams) { p.boots = 2 }), testFrom, testNow) == nil {
		t.Error("the manager is not told the time")
	}
	if ag.Handle(goodAsk(t, ag, testNow, nil), testFrom, testNow) == nil {
		t.Error("the manager is not answered")
	}
	// recorded messages of long ago take no place of those that could be sent again now
	for i := range 5 {
		ag.Handle(goodAsk(t, ag, testNow, func(p *msgParams) { p.boots, p.salt = 1, uint64(100+i) }), testFrom, testNow) //nolint:gosec // small
	}
	if n := len(ag.users["nms"].seen.of); n != 1 {
		t.Errorf("%d messages in the window are remembered, want the one that was answered", n)
	}
}

// As many messages from outside the time window are remembered as from inside it: somebody who has a few hundred of them must not get a report for each by sending
// them round and round.
func TestOldMessagesAreRememberedAsLongAsNewOnes(t *testing.T) {
	ag := testAgent(t, SHA256, 3, testTree(t, 1))
	var old [][]byte
	for i := range 1000 {
		old = append(old, goodAsk(t, ag, testNow, func(p *msgParams) { p.boots, p.salt = 1, uint64(i) })) //nolint:gosec // small
	}
	send := func(at time.Time) (n int) {
		for i, m := range old {
			if ag.Handle(m, netip.MustParseAddrPort("192.0.2.66:1"), at.Add(time.Duration(i)*time.Second)) != nil {
				n++
			}
		}
		return n
	}
	if n := send(testNow); n != len(old) {
		t.Fatalf("%d reports to %d messages", n, len(old))
	}
	other := 0
	for i, m := range old {
		if ag.Handle(m, netip.MustParseAddrPort("192.0.2.67:1"), testNow.Add(time.Duration(2000+i)*time.Second)) != nil {
			other++
		}
	}
	if other != 0 {
		t.Errorf("%d of the recorded messages got a report again for somebody else", other)
	}
}

// The checks of digests cost time, which is limited in all: over it nothing is checked, whoever sends.
func TestTheWorkOnDigestsHasALimit(t *testing.T) {
	saved := limitDigests
	limitDigests = rate{perSecond: 10, burst: 20}
	defer func() { limitDigests = saved }()
	ag := testAgent(t, SHA256, 3, testTree(t, 1))
	bad := ask(t, SHA256, pduGet, 0, 0, nil, func(p *msgParams) { p.authKey = make([]byte, 32) })
	for range 50 {
		ag.Handle(bad, testFrom, testNow)
	}
	if c := ag.Counters(); c.WrongDigests != 20 || c.Limited != 30+c.WrongDigests-c.Reports {
		t.Errorf("%+v", c)
	}
	if ag.Handle(goodAsk(t, ag, testNow, nil), testFrom, testNow) != nil {
		t.Error("a digest was checked over the limit")
	}
	if ag.Handle(goodAsk(t, ag, testNow, nil), testFrom, testNow.Add(time.Second)) == nil {
		t.Error("not answered a second later")
	}
}

// Only a digest of the full length counts: a short one could be guessed.
func TestADigestThatIsCutIsRefused(t *testing.T) {
	ag := testAgent(t, SHA256, 3, testTree(t, 1))
	good := ask(t, SHA256, pduGet, 0, 0, nil, nil)
	m, err := readMessage(good)
	if err != nil {
		t.Fatal(err)
	}
	u := ag.users["nms"]
	if !ag.genuine(good, m, u.agentUser) {
		t.Fatal("a good message is refused")
	}
	for n := range m.auth.end - m.auth.pos {
		// the digest of the message as it would be with a parameter of n octets of zeros, which is what a sender who wants a short one would make
		short := m
		body := append(append(append([]byte(nil), good[:m.auth.pos]...), make([]byte, n)...), good[m.auth.end:]...)
		short.auth = reader{b: body, pos: m.auth.pos, end: m.auth.pos + n}
		copy(body[m.auth.pos:], digestOf(u.agentUser, body)[:n])
		if ag.genuine(body, short, u.agentUser) {
			t.Errorf("a digest of %d octets is taken", n)
		}
	}
}

// What is remembered of the messages is each user's own: one who asks much does not make the agent forget another's.
func TestAUserDoesNotPushOutTheMessagesOfAnother(t *testing.T) {
	tr := testTree(t, 1)
	ag, err := NewAgent(AgentConfig{EngineID: testEngine, Boots: 3, Start: testStart, View: func() *Tree { return tr }, Users: []AgentUser{
		{Name: "nms", Auth: SHA256, AuthPass: []byte("auth password"), PrivPass: []byte("priv password")}, {Name: "two", Auth: SHA256, AuthPass: []byte("auth password"), PrivPass: []byte("priv password")}}})
	if err != nil {
		t.Fatal(err)
	}
	rec := goodAsk(t, ag, testNow, nil)
	ag.Handle(rec, testFrom, testNow)
	for i := range replayKept + 1 {
		now := testNow.Add(time.Duration(i) * 5 * time.Millisecond)
		if ag.Handle(goodAsk(t, ag, now, func(p *msgParams) { p.user, p.salt = "two", uint64(i) }), testFrom, now) == nil { //nolint:gosec // small
			t.Fatal(i)
		}
	}
	if ag.Handle(rec, netip.MustParseAddrPort("192.0.2.66:1"), testNow.Add(30*time.Second)) != nil {
		t.Error("a recorded message is answered to somebody else")
	}
	if n := len(ag.users["two"].seen.of); n != replayKept {
		t.Errorf("%d messages are kept", n)
	}
}

func digestOf(u agentUser, b []byte) []byte {
	h := hmac.New(u.auth.hash(), u.authKey)
	h.Write(b)
	return h.Sum(nil)
}
