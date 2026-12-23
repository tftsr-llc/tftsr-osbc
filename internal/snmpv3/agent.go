// SPDX-License-Identifier: AGPL-3.0-only

package snmpv3

import (
	"bytes"
	"container/list"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"time"
)

// The agent answers the read requests of SNMPv3 (RFC 3412, 3414 and 3416): Get, GetNext and GetBulk of authenticated users whose messages are encrypted. Anything of
// SNMPv1 and v2c is dropped, a lower security level is refused with the report the standard asks for, and a Set is always refused.

// AgentUser is a user of the agent. Every user reads the same view.
type AgentUser struct {
	Name     string
	Auth     Auth
	AuthPass []byte
	PrivPass []byte // AES-128
}

// AgentConfig is the engine of an agent.
type AgentConfig struct {
	EngineID []byte
	Boots    uint32 // more with every start, kept over a restart
	Start    time.Time
	Users    []AgentUser
	View     func() *Tree
}

// AgentCounters count what came in and what became of it. The usmStats of the standard are among them.
type AgentCounters struct {
	Received, Answered, Reports, Limited, Replayed                                                       uint64
	Malformed, BadVersions                                                                               uint64
	UnknownEngineIDs, UnknownUserNames, UnsupportedSecLevels, WrongDigests, NotInTimeWindows, Decryption uint64
	Refused                                                                                              uint64 // Set requests
}

const (
	pduGetNext = 0xa1
	pduSet     = 0xa3
	pduGetBulk = 0xa5

	oidUnknownPDUHandlers = "1.3.6.1.6.3.11.2.1.3.0"
	oidUnknownContexts    = "1.3.6.1.6.3.12.1.5.0"

	errTooBig   = 1
	errNoAccess = 6

	timeWindow  = 150  // seconds (RFC 3414)
	bulkSize    = 1400 // a GetBulk is answered with one datagram that is not fragmented
	answerSize  = 8192
	replayKept  = 4096 // messages of a user in the time window that are remembered
	staleKept   = 4096 // and outside it: with few, a few more of them that are sent round and round would each get a report again
	replayTimes = 3    // a manager that got no answer may send the same message again
)

// The limits. Whoever can send with the address of a manager must not be able to lock it out, so what is not authenticated and what is have different ones:
//
//   - failed: messages of a source that are damaged, or fail to authenticate. Over it they get no report. A digest is still checked, so the manager at the same
//     address is still heard.
//   - reports: the answers to messages nobody authenticated (discovery and errors), per source and in all.
//   - digests: the digests that are checked, in all, whoever sends: it bounds the time of the processor that a flood can take.
//   - messages and signed reports: per user, only after the digest was right.
var (
	limitFailed     = rate{perSecond: 500, burst: 1000}
	limitReports    = rate{perSecond: 10, burst: 20}
	limitReportsAll = rate{perSecond: 50, burst: 100}
	limitDigests    = rate{perSecond: 20000, burst: 20000}
	limitUser       = rate{perSecond: 500, burst: 1000}
	limitSigned     = rate{perSecond: 10, burst: 20}
)

type agentUser struct {
	auth             Auth
	authKey, privKey []byte
}

// userState is a user with what the agent remembers of them.
type userState struct {
	agentUser
	messages, signed bucket
	seen, stale      replays
}

// Agent is the engine. It is safe for concurrent use.
type Agent struct {
	cfg   AgentConfig
	users map[string]*userState

	mu      sync.Mutex // guards what follows, and what is in users besides the keys
	n       AgentCounters
	salt    uint64
	failed  sources
	reports sources
	all     bucket
	digests bucket
}

// NewAgent checks the configuration and localizes the keys; the passwords are cleared.
func NewAgent(cfg AgentConfig) (*Agent, error) {
	if n := len(cfg.EngineID); n < 5 || n > 32 || cfg.EngineID[0]&0x80 == 0 {
		return nil, errors.New("snmpv3: the engine ID is 5 to 32 octets with its first bit set")
	}
	if cfg.Boots == 0 || cfg.Boots > maxInt31 {
		return nil, errors.New("snmpv3: the engine boots count is 1 to 2147483647")
	}
	if cfg.View == nil {
		return nil, errors.New("snmpv3: an agent needs a view")
	}
	a := &Agent{cfg: cfg, users: map[string]*userState{}}
	for _, u := range cfg.Users {
		if u.Name == "" || len(u.Name) > 32 || u.Auth.hash() == nil || len(u.AuthPass) < MinPasswordLen || len(u.PrivPass) < MinPasswordLen {
			return nil, fmt.Errorf("snmpv3: the user %q needs a name, an authentication protocol and two passwords of at least %d characters", u.Name, MinPasswordLen)
		}
		if _, ok := a.users[u.Name]; ok {
			return nil, fmt.Errorf("snmpv3: the user %q is there twice", u.Name)
		}
		a.users[u.Name] = &userState{agentUser: agentUser{auth: u.Auth, authKey: localize(u.Auth, u.AuthPass, cfg.EngineID), privKey: localize(u.Auth, u.PrivPass, cfg.EngineID)[:16]},
			seen: replays{keep: replayKept}, stale: replays{keep: staleKept}}
		clear(u.AuthPass)
		clear(u.PrivPass)
	}
	a.cfg.Users = nil
	var r [8]byte
	if err := fill(r[:]); err != nil {
		return nil, err
	}
	a.salt = beUint64(r[:])
	return a, nil
}

// Counters gives the counts since the start.
func (a *Agent) Counters() AgentCounters {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.n
}

// Time is snmpEngineTime: the seconds since the engine started.
func (a *Agent) Time(now time.Time) uint32 {
	d := now.Sub(a.cfg.Start)
	if d < 0 {
		return 0
	}
	return uint32(d / time.Second & maxInt31) //nolint:gosec // masked
}

func (a *Agent) count(c func(*AgentCounters)) {
	a.mu.Lock()
	c(&a.n)
	a.mu.Unlock()
}

// Handle takes one datagram and gives the answer, nil for none.
func (a *Agent) Handle(b []byte, from netip.AddrPort, now time.Time) []byte {
	a.count(func(n *AgentCounters) { n.Received++ })
	m, err := readMessage(b)
	if err != nil {
		a.fail(from, now, func(n *AgentCounters) *uint64 {
			if m.badVersion {
				return &n.BadVersions
			}
			return &n.Malformed
		})
		return nil
	}
	if !bytes.Equal(m.engineID, a.cfg.EngineID) { // the discovery (RFC 3414, section 4), or a manager that knows another engine at this address
		return a.report(m, from, now, oidUnknownEngineID, func(n *AgentCounters) *uint64 { return &n.UnknownEngineIDs })
	}
	us, ok := a.users[string(m.user)]
	if !ok {
		return a.report(m, from, now, oidUnknownUserName, func(n *AgentCounters) *uint64 { return &n.UnknownUserNames })
	}
	if m.flags&(flagAuth|flagPriv) != flagAuth|flagPriv {
		return a.report(m, from, now, oidUnsupportedSecLevel, func(n *AgentCounters) *uint64 { return &n.UnsupportedSecLevels })
	}
	if !a.limited(func() bool { return a.digests.take(limitDigests, now) }) {
		return nil
	}
	u := us.agentUser
	if !a.genuine(b, m, u) {
		return a.report(m, from, now, oidWrongDigest, func(n *AgentCounters) *uint64 { return &n.WrongDigests })
	}
	// from here on the message is one of the user, though anybody who recorded it can have sent it
	etime := a.Time(now)
	if a.cfg.Boots == maxInt31 || int64(m.boots) != int64(a.cfg.Boots) || absDiff32(uint32(m.time), etime) > timeWindow { //nolint:gosec // not negative
		if !a.fresh(&us.stale, b, from) {
			return nil
		}
		c := a.next(func(n *AgentCounters) *uint64 { return &n.NotInTimeWindows })
		return a.signedReport(m, now, us, false, 0, counterBind(oidNotInTimeWindow, c))
	}
	if !a.fresh(&us.seen, b, from) || !a.limited(func() bool { return us.messages.take(limitUser, now) }) {
		return nil
	}
	enc, err := m.data.next(0x04)
	if err != nil || !m.data.done() || len(m.priv) != 8 {
		return a.signedReport(m, now, us, false, 0, counterBind(oidDecryptionError, a.next(func(n *AgentCounters) *uint64 { return &n.Decryption })))
	}
	iv := make([]byte, 16)
	putBE32(iv, uint32(m.boots))    //nolint:gosec // not negative
	putBE32(iv[4:], uint32(m.time)) //nolint:gosec // not negative
	copy(iv[8:], m.priv)
	plain, err := cfb128Decrypt(u.privKey, iv, enc.bytes())
	if err != nil {
		return nil
	}
	r := reader{b: plain, end: len(plain)}
	q, err := readScoped(&r)
	if err != nil {
		// with a wrong privacy password a message is signed well and holds noise: the manager is told so
		return a.signedReport(m, now, us, false, 0, counterBind(oidDecryptionError, a.next(func(n *AgentCounters) *uint64 { return &n.Decryption })))
	}
	switch q.tag {
	case pduGet, pduGetNext, pduGetBulk, pduSet:
	default: // a notification, an answer or a report: not for an agent
		a.count(func(n *AgentCounters) { n.Malformed++ })
		return nil
	}
	if !bytes.Equal(q.engine, a.cfg.EngineID) {
		return a.signedReport(m, now, us, true, q.id, counterBind(oidUnknownPDUHandlers, 1))
	}
	if len(q.context) != 0 {
		return a.signedReport(m, now, us, true, q.id, counterBind(oidUnknownContexts, 1))
	}
	a.count(func(n *AgentCounters) {
		if q.tag == pduSet {
			n.Refused++
		} else {
			n.Answered++
		}
	})
	return a.serve(m, q, u, now)
}

// serve answers a request.
func (a *Agent) serve(m message, q request, u agentUser, now time.Time) []byte {
	if q.tag == pduSet {
		index := int32(0)
		if len(q.names) > 0 {
			index = 1
		}
		return a.answer(m, now, u, true, pduResponse, q.id, errNoAccess, index, q.binds)
	}
	t := a.cfg.View()
	size := min(m.maxSize, answerSize)
	var binds []byte
	if q.tag == pduGetBulk {
		size = min(size, bulkSize)
		binds = bulk(t, q, size-a.overhead(u, m))
	} else {
		for _, n := range q.names {
			if q.tag == pduGet {
				binds = append(binds, t.get(n)...)
			} else {
				_, b, _ := t.after(n)
				binds = append(binds, b...)
			}
		}
	}
	out := a.answer(m, now, u, true, pduResponse, q.id, 0, 0, binds)
	if len(out) > size {
		return a.answer(m, now, u, true, pduResponse, q.id, errTooBig, 0, nil)
	}
	return out
}

// overhead is no less than what a message has around its bindings.
func (a *Agent) overhead(u agentUser, m message) int {
	return 110 + 2*len(a.cfg.EngineID) + len(m.user) + u.auth.macLen()
}

// bulk is GetBulk (RFC 3416, 4.2.3): as many bindings as fit into room, and none after every repeated name came to the end.
func bulk(t *Tree, q request, room int) []byte {
	fixed := min(max(int(q.a), 0), len(q.names))
	var out []byte
	for _, n := range q.names[:fixed] {
		_, b, _ := t.after(n)
		if len(out)+len(b) > room {
			return out
		}
		out = append(out, b...)
	}
	at := append([]Name(nil), q.names[fixed:]...)
	for range max(q.b, 0) {
		more := false
		for i := range at {
			n, b, ok := t.after(at[i])
			if len(out)+len(b) > room {
				return out
			}
			out, at[i], more = append(out, b...), n, more || ok
		}
		if !more {
			break
		}
	}
	return out
}

// genuine checks the digest over the message with the authentication parameter set to zeros.
func (a *Agent) genuine(b []byte, m message, u agentUser) bool {
	mac := m.auth.bytes()
	if len(mac) != u.auth.macLen() {
		return false
	}
	h := hmac.New(u.auth.hash(), u.authKey)
	h.Write(b[:m.auth.pos])
	h.Write(make([]byte, len(mac)))
	h.Write(b[m.auth.end:])
	return hmac.Equal(h.Sum(nil)[:len(mac)], mac)
}

// replays remembers the last messages, up to keep of them.
type replays struct {
	keep   int
	of     map[[32]byte]*seen
	order  [][32]byte // the ring of what is in of
	oldest int
}

type seen struct {
	from  netip.AddrPort
	times int
}

// fresh refuses a message that was seen before: from another address or port always, from the same one after a few times (a manager that got no answer sends it
// again). The last messages of each user are remembered, not all of the time window: at the limit of a user they are those of 8 seconds, for a manager that asks 25
// times a second those of the whole window. Somebody who records messages and sends one again after that makes the agent answer it once more, encrypted, with what is
// true then: they learn nothing and change nothing, and the limits of the user hold.
func (a *Agent) fresh(r *replays, b []byte, from netip.AddrPort) bool {
	k := sha256.Sum256(b)
	a.mu.Lock()
	defer a.mu.Unlock()
	if s, ok := r.of[k]; ok {
		if s.times++; s.from != from || s.times > replayTimes {
			a.n.Replayed++
			return false
		}
		return true
	}
	if r.of == nil {
		r.of = map[[32]byte]*seen{}
	}
	if len(r.order) < r.keep {
		r.order = append(r.order, k)
	} else {
		delete(r.of, r.order[r.oldest])
		r.order[r.oldest] = k
		r.oldest = (r.oldest + 1) % r.keep
	}
	r.of[k] = &seen{from: from, times: 1}
	return true
}

// limited runs take, which takes from a bucket, and counts a message that is over its limit. It is false for one.
func (a *Agent) limited(take func() bool) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if take() {
		return true
	}
	a.n.Limited++
	return false
}

// fail charges a message that nobody authenticated to its source, and counts it with f. It is false over the limit: then it is counted as that alone.
func (a *Agent) fail(from netip.AddrPort, now time.Time, f func(*AgentCounters) *uint64) (uint32, bool) {
	if !a.limited(func() bool { return a.failed.take(from.Addr(), limitFailed, now) }) {
		return 0, false
	}
	return a.next(f), true
}

// next counts one up and gives the count, as a Counter32.
func (a *Agent) next(f func(*AgentCounters) *uint64) uint32 {
	a.mu.Lock()
	defer a.mu.Unlock()
	c := f(&a.n)
	*c++
	return uint32(*c & 0xffffffff) //nolint:gosec // masked
}

func counterBind(oid string, v uint32) []byte {
	b, _ := encodeBinds([]VarBind{{OID: oid, Value: Counter32(v)}}) // the OIDs are our constants
	return b
}

// report answers a message that nobody authenticated: small, neither signed nor encrypted, only when the sender asks for it, and limited, so that the agent cannot be
// used to send much to somebody else, or to try names quickly.
func (a *Agent) report(m message, from netip.AddrPort, now time.Time, oid string, f func(*AgentCounters) *uint64) []byte {
	c, ok := a.fail(from, now, f)
	if !ok || m.flags&flagReportable == 0 || !a.mayReport(from, now) {
		return nil
	}
	id := int32(0)
	if m.flags&flagPriv == 0 {
		if q, err := readScoped(&m.data); err == nil {
			id = q.id
		}
	}
	out, err := encodeMessage(msgParams{msgID: m.id, engineID: a.cfg.EngineID, boots: a.cfg.Boots, etime: a.Time(now), user: string(m.user), ctxEngine: a.cfg.EngineID,
		pdu: pdu(pduReport, id, 0, 0, counterBind(oid, c)), maxSize: MaxRequest})
	if err != nil {
		return nil
	}
	return out
}

func (a *Agent) mayReport(from netip.AddrPort, now time.Time) bool {
	ok := a.limited(func() bool { return a.reports.take(from.Addr(), limitReports, now) && a.all.take(limitReportsAll, now) })
	if ok {
		a.count(func(n *AgentCounters) { n.Reports++ })
	}
	return ok
}

// signedReport is a report to a user whose digest was right. The limit is the user's own, so that nobody else can use it up; a recorded message that is sent again gets
// only a few (fresh).
func (a *Agent) signedReport(m message, now time.Time, us *userState, private bool, id int32, binds []byte) []byte {
	if m.flags&flagReportable == 0 || !a.limited(func() bool { return us.signed.take(limitSigned, now) }) {
		return nil
	}
	a.count(func(n *AgentCounters) { n.Reports++ })
	return a.answer(m, now, us.agentUser, private, pduReport, id, 0, 0, binds)
}

// answer builds a signed message to the user, encrypted when private.
func (a *Agent) answer(m message, now time.Time, u agentUser, private bool, tag byte, id, status, index int32, binds []byte) []byte {
	p := msgParams{msgID: m.id, engineID: a.cfg.EngineID, boots: a.cfg.Boots, etime: a.Time(now), user: string(m.user), auth: u.auth, authKey: u.authKey,
		ctxEngine: a.cfg.EngineID, pdu: pdu(tag, id, status, index, binds), maxSize: MaxRequest}
	if private {
		a.mu.Lock()
		a.salt++
		p.privKey, p.salt = u.privKey, a.salt
		a.mu.Unlock()
	}
	out, err := encodeMessage(p)
	if err != nil {
		return nil
	}
	return out
}

func pdu(tag byte, id, status, index int32, binds []byte) []byte {
	return tlv(tag, cat(integer(int64(id)), integer(int64(status)), integer(int64(index)), tlv(0x30, binds)))
}

// ---- limits ---------------------------------------------------------------------------------------

type rate struct{ perSecond, burst float64 }

type bucket struct {
	left float64
	at   time.Time
}

func (b *bucket) take(r rate, now time.Time) bool {
	if b.at.IsZero() {
		b.left = r.burst
	} else if d := now.Sub(b.at); d > 0 {
		b.left = min(r.burst, b.left+d.Seconds()*r.perSecond)
	}
	b.at = now
	if b.left < 1 {
		return false
	}
	b.left--
	return true
}

// maxSources bounds how many addresses are remembered: more than the sources a configuration can list are only there with prefixes.
const maxSources = 1024

// sources has a bucket for each address that was heard of late. When it is full the one that was not heard for longest is forgotten, and starts anew when it is heard
// again: a source that is refused because of the others would be a way to lock it out.
type sources struct {
	of    map[netip.Addr]*list.Element
	order list.List // of *source, the newest first
}

type source struct {
	addr netip.Addr
	b    bucket
}

func (s *sources) len() int { return len(s.of) }

func (s *sources) take(a netip.Addr, r rate, now time.Time) bool {
	e, ok := s.of[a]
	if ok {
		s.order.MoveToFront(e)
	} else {
		if s.of == nil {
			s.of = map[netip.Addr]*list.Element{}
		}
		if len(s.of) >= maxSources {
			if old, ok := s.order.Remove(s.order.Back()).(*source); ok {
				delete(s.of, old.addr)
			}
		}
		e = s.order.PushFront(&source{addr: a})
		s.of[a] = e
	}
	src, ok := e.Value.(*source)
	return ok && src.b.take(r, now)
}
