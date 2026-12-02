// SPDX-License-Identifier: AGPL-3.0-only

package snmpv3

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher" //nolint:staticcheck // the deprecated CFB is the reference the hand-made one is checked against
	"errors"
	"net"
	"sync"
	"testing"
	"time"
)

// agent is a receiver of INFORMs: the authoritative engine. It answers the discovery with a Report, checks the time window, and confirms.
type agent struct {
	t       *testing.T
	conn    net.PacketConn
	id      []byte
	user    string
	auth    Auth
	authKey []byte
	privKey []byte
	started time.Time

	mu          sync.Mutex
	boots       uint32
	skew        time.Duration
	drop        int   // the first informs it does not answer
	errStatus   int64 // the error status of its Response
	forgeKey    []byte
	respSkew    uint32 // seconds added to the engine time of the Response
	wrongMsgID  bool   // the Response has the right request id and another message id: a recorded one replayed
	discoveries int
	informs     [][]byte
	last        *inbound
}

func newAgent(t *testing.T, auth Auth, priv bool, user, authPass, privPass string) *agent {
	t.Helper()
	pc, err := (&net.ListenConfig{}).ListenPacket(context.Background(), "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	a := &agent{t: t, conn: pc, id: []byte{0x80, 0x00, 0x1f, 0x88, 0x04, 9, 8, 7, 6, 5, 4, 3}, user: user, auth: auth, boots: 4, started: time.Now()}
	a.authKey = localize(auth, []byte(authPass), a.id)
	if priv {
		a.privKey = localize(auth, []byte(privPass), a.id)[:16]
	}
	t.Cleanup(func() { _ = pc.Close() })
	go a.serve()
	return a
}

func (a *agent) addr() string { return a.conn.LocalAddr().String() }

func (a *agent) now() uint32 {
	return uint32(((time.Since(a.started) + a.skew) / time.Second) & 0x7fffffff)
}

func (a *agent) reply(to net.Addr, p msgParams) {
	m, err := encodeMessage(p)
	if err != nil {
		a.t.Error(err)
		return
	}
	_, _ = a.conn.WriteTo(m, to)
}

func (a *agent) report(to net.Addr, msgID int64, oid string, authenticated bool) {
	p := msgParams{msgID: int32(msgID & 0x3fffffff), engineID: a.id, boots: a.boots, etime: a.now(), ctxEngine: a.id,
		pdu: tlv(pduReport, cat(integer(0), integer(0), integer(0), tlv(0x30, tlv(0x30, cat(tlv(0x06, mustOID(a.t, oid)), Unsigned(1).encode())))))}
	if authenticated {
		// RFC 3414 (3.2, step 7): the report of a time window that is not met is authenticated and not encrypted, whatever the request was
		p.user, p.auth, p.authKey, p.salt = a.user, a.auth, a.authKey, 77
	}
	a.reply(to, p)
}

func mustOID(t *testing.T, s string) []byte {
	t.Helper()
	b, err := encodeOID(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func (a *agent) serve() {
	buf := make([]byte, 65535)
	for {
		n, from, err := a.conn.ReadFrom(buf)
		if err != nil {
			return
		}
		msg := append([]byte(nil), buf[:n]...)
		in, err := parseMessage(msg, &keySet{auth: a.auth, authKey: a.authKey, privKey: a.privKey})
		a.mu.Lock()
		switch {
		case errors.Is(err, errBadDigest):
			a.mu.Unlock()
			a.report(from, in.MsgID, oidWrongDigest, false) // the user is known but the digest is not
			continue
		case err != nil:
			a.mu.Unlock()
			continue
		case !in.Authenticated && in.PDUTag == pduGet && len(in.EngineID) == 0:
			a.discoveries++
			a.mu.Unlock()
			a.report(from, in.MsgID, oidUnknownEngineID, false)
			continue
		case in.Authenticated && in.PDUTag == pduInform:
			a.informs = append(a.informs, msg)
			a.last = in
			if a.drop > 0 {
				a.drop--
				a.mu.Unlock()
				continue
			}
			boots, now, errStatus, forge := a.boots, a.now(), a.errStatus, a.forgeKey
			a.mu.Unlock()
			if in.Boots != boots || absDiff(in.Time, now) > 150 {
				a.report(from, in.MsgID, oidNotInTimeWindow, true)
				continue
			}
			p := msgParams{msgID: int32(in.MsgID & 0x3fffffff), engineID: a.id, boots: boots, etime: now + a.respSkew, user: a.user, auth: a.auth, authKey: a.authKey, privKey: a.privKey, salt: 99,
				ctxEngine: a.id, pdu: tlv(pduResponse, cat(integer(in.ReqID), integer(errStatus), integer(0), tlv(0x30, nil)))}
			if forge != nil {
				p.authKey = forge
			}
			if a.wrongMsgID {
				p.msgID++
			}
			a.reply(from, p)
			continue
		}
		a.mu.Unlock()
	}
}

func absDiff(a, b uint32) uint32 {
	if a > b {
		return a - b
	}
	return b - a
}

func newClient(t *testing.T, auth Auth, priv bool, authPass, privPass string, tries int, timeout time.Duration) *Client {
	t.Helper()
	cfg := ClientConfig{User: "osbc", Auth: auth, AuthPass: []byte(authPass), Priv: priv, Start: time.Now().Add(-time.Minute), Tries: tries, Timeout: timeout}
	if priv {
		cfg.PrivPass = []byte(privPass)
	}
	c, err := NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

var testBinds = []VarBind{{OID: "1.3.6.1.4.1.32473.10.1.1", Value: String("license.grace")}, {OID: "1.3.6.1.4.1.32473.10.1.4", Value: Unsigned(7)}}

func TestAnInformIsConfirmedByTheReceiver(t *testing.T) {
	for _, auth := range []Auth{SHA1, SHA256, SHA512} {
		for _, priv := range []bool{true, false} {
			a := newAgent(t, auth, priv, "osbc", "authpassword", "privpassword")
			c := newClient(t, auth, priv, "authpassword", "privpassword", 3, time.Second)
			for i := 0; i < 2; i++ {
				if err := c.Inform(context.Background(), a.addr(), "1.3.6.1.4.1.32473.10.0.1", testBinds); err != nil {
					t.Fatalf("%s priv=%v: %v", auth, priv, err)
				}
			}
			a.mu.Lock()
			if a.discoveries != 1 || len(a.informs) != 2 { // the receiver is learned once and remembered
				t.Errorf("%s priv=%v: %d discoveries, %d informs", auth, priv, a.discoveries, len(a.informs))
			}
			in := a.last
			a.mu.Unlock()
			wantLevel := byte(0x01)
			if priv {
				wantLevel = 0x03
			}
			if in.Flags&0x03 != wantLevel || in.Flags&0x04 == 0 || in.User != "osbc" || !bytes.Equal(in.EngineID, a.id) || in.Boots != 4 || in.PDUTag != pduInform {
				t.Errorf("%s priv=%v: %+v", auth, priv, in)
			}
			if len(in.Binds) != 4 || in.Binds[0].OID != "1.3.6.1.2.1.1.3.0" || in.Binds[1].OID != "1.3.6.1.6.3.1.1.4.1.0" || in.Binds[2].OID != "1.3.6.1.4.1.32473.10.1.1" || in.Binds[3].Tag != 0x42 {
				t.Errorf("%s priv=%v: %+v", auth, priv, in.Binds)
			}
		}
	}
}

func TestAnInformIsSentAgainUntilAnswered(t *testing.T) {
	a := newAgent(t, SHA256, true, "osbc", "authpassword", "privpassword")
	a.drop = 2
	c := newClient(t, SHA256, true, "authpassword", "privpassword", 3, 150*time.Millisecond)
	if err := c.Inform(context.Background(), a.addr(), "1.3.6.1.4.1.32473.10.0.1", testBinds); err != nil {
		t.Fatal(err)
	}
	a.mu.Lock()
	if len(a.informs) != 3 || !bytes.Equal(a.informs[0], a.informs[1]) || !bytes.Equal(a.informs[1], a.informs[2]) {
		t.Errorf("%d informs, not the same message each time", len(a.informs))
	}
	a.mu.Unlock()
	// and when no try is answered, it says so
	a.mu.Lock()
	a.drop = 99
	a.mu.Unlock()
	err := c.Inform(context.Background(), a.addr(), "1.3.6.1.4.1.32473.10.0.1", testBinds)
	if !errors.Is(err, ErrNoAnswer) {
		t.Errorf("%v", err)
	}
}

func TestAnErrorStatusOfTheReceiverIsReported(t *testing.T) {
	a := newAgent(t, SHA256, true, "osbc", "authpassword", "privpassword")
	a.errStatus = 5
	c := newClient(t, SHA256, true, "authpassword", "privpassword", 2, time.Second)
	var re *ResponseError
	if err := c.Inform(context.Background(), a.addr(), "1.3.6.1.4.1.32473.10.0.1", testBinds); !errors.As(err, &re) || re.Status != 5 {
		t.Errorf("%v", err)
	}
}

func TestAWrongPasswordIsReportedNotWaitedOutForever(t *testing.T) {
	a := newAgent(t, SHA256, true, "osbc", "authpassword", "privpassword")
	c := newClient(t, SHA256, true, "another-password", "privpassword", 2, time.Second)
	var re *ReportError
	if err := c.Inform(context.Background(), a.addr(), "1.3.6.1.4.1.32473.10.0.1", testBinds); !errors.As(err, &re) || re.Name != "usmStatsWrongDigests" {
		t.Errorf("%v", err)
	}
}

func TestARestartedReceiverIsLearnedAgain(t *testing.T) {
	a := newAgent(t, SHA256, true, "osbc", "authpassword", "privpassword")
	c := newClient(t, SHA256, true, "authpassword", "privpassword", 2, time.Second)
	if err := c.Inform(context.Background(), a.addr(), "1.3.6.1.4.1.32473.10.0.1", testBinds); err != nil {
		t.Fatal(err)
	}
	// the receiver restarts (one more boot) and, at the next INFORM, says the time window is not met; the sender asks again who it is and goes on
	a.mu.Lock()
	a.boots = 5
	before := a.discoveries
	a.mu.Unlock()
	if err := c.Inform(context.Background(), a.addr(), "1.3.6.1.4.1.32473.10.0.1", testBinds); err != nil {
		t.Fatal(err)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.discoveries != before+1 || a.last.Boots != 5 {
		t.Errorf("discoveries %d (was %d), boots %d", a.discoveries, before, a.last.Boots)
	}
}

func TestAResponseSignedWithOtherKeysIsNotTaken(t *testing.T) {
	a := newAgent(t, SHA256, true, "osbc", "authpassword", "privpassword")
	a.forgeKey = bytes.Repeat([]byte{7}, 32)
	c := newClient(t, SHA256, true, "authpassword", "privpassword", 2, 200*time.Millisecond)
	if err := c.Inform(context.Background(), a.addr(), "1.3.6.1.4.1.32473.10.0.1", testBinds); !errors.Is(err, ErrNoAnswer) {
		t.Errorf("a forged Response confirmed the notification: %v", err)
	}
}

func TestACancelledInformReturnsAtOnce(t *testing.T) {
	a := newAgent(t, SHA256, true, "osbc", "authpassword", "privpassword")
	a.drop = 99
	c := newClient(t, SHA256, true, "authpassword", "privpassword", 3, 5*time.Second)
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	if err := c.Inform(ctx, a.addr(), "1.3.6.1.4.1.32473.10.0.1", testBinds); err == nil || time.Since(start) > 3*time.Second {
		t.Errorf("%v after %s", err, time.Since(start))
	}
}

func TestTheClientIsChecked(t *testing.T) {
	ok := func() ClientConfig {
		return ClientConfig{User: "osbc", Auth: SHA256, AuthPass: []byte("authpassword"), Priv: true, PrivPass: []byte("privpassword")}
	}
	if _, err := NewClient(ok()); err != nil {
		t.Fatal(err)
	}
	for name, mut := range map[string]func(*ClientConfig){
		"md5":            func(c *ClientConfig) { c.Auth = "md5" },
		"no user":        func(c *ClientConfig) { c.User = "" },
		"short password": func(c *ClientConfig) { c.AuthPass = []byte("short") },
		"short priv":     func(c *ClientConfig) { c.PrivPass = []byte("short") },
		"stray priv":     func(c *ClientConfig) { c.Priv = false },
		"many tries":     func(c *ClientConfig) { c.Tries = 50 },
		"negative":       func(c *ClientConfig) { c.Timeout = -time.Second },
	} {
		c := ok()
		mut(&c)
		if _, err := NewClient(c); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	cfg := ok()
	ap, pp := cfg.AuthPass, cfg.PrivPass
	if _, err := NewClient(cfg); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ap, make([]byte, len(ap))) || !bytes.Equal(pp, make([]byte, len(pp))) {
		t.Error("the passwords were not cleared")
	}
}

func TestTheHandMadeCFBMatchesTheStandardLibrary(t *testing.T) {
	key := bytes.Repeat([]byte{3}, 16)
	iv := bytes.Repeat([]byte{9}, 16)
	for _, n := range []int{1, 15, 16, 17, 100} {
		plain := bytes.Repeat([]byte("abcdefg"), n/7+1)[:n]
		ours, err := cfb128Encrypt(key, iv, plain)
		if err != nil {
			t.Fatal(err)
		}
		blk, _ := aes.NewCipher(key)
		ref := make([]byte, len(plain))
		cipher.NewCFBEncrypter(blk, iv).XORKeyStream(ref, plain) //nolint:staticcheck // the reference
		if !bytes.Equal(ours, ref) {
			t.Errorf("length %d: the encryption differs", len(plain))
		}
		back, err := cfb128Decrypt(key, iv, ours)
		if err != nil || !bytes.Equal(back, plain) {
			t.Errorf("length %d: the decryption differs", len(plain))
		}
	}
}

func TestMessagesThatAreNotOursAreRefused(t *testing.T) {
	for name, m := range map[string][]byte{"empty": nil, "short": {0x30, 0x05, 1}, "not a sequence": {0x04, 0x01, 0x00}, "truncated": {0x30, 0x20, 0x02, 0x01, 0x03}} {
		if _, err := parseMessage(m, nil); err == nil {
			t.Errorf("%s was read", name)
		}
	}
	// an authenticated message when there are no keys is refused, and so is one of a lower level than the keys' (a downgrade)
	c := config(SHA256, true)
	s, _ := New(c)
	msg, _ := s.Trap(c.Start, "1.3.6.1.4.1.32473.10.0.1", nil)
	if _, err := parseMessage(msg, nil); err == nil {
		t.Error("an authenticated message was read without keys")
	}
	if _, err := parseMessage(msg, &keySet{auth: SHA256, authKey: s.authKey}); err == nil {
		t.Error("an encrypted message was read at the level without encryption")
	}
	in, err := parseMessage(msg, &keySet{auth: SHA256, authKey: s.authKey, privKey: s.privKey})
	if err != nil || !in.Authenticated || in.PDUTag != 0xa7 || len(in.Binds) != 2 {
		t.Errorf("%v %+v", err, in)
	}
	bad := append([]byte(nil), msg...)
	bad[len(bad)-1] ^= 1
	if _, err := parseMessage(bad, &keySet{auth: SHA256, authKey: s.authKey, privKey: s.privKey}); err == nil {
		t.Error("a damaged message was accepted")
	}
}

func TestAResponseWithAnotherMessageIDIsNotTaken(t *testing.T) {
	a := newAgent(t, SHA256, true, "osbc", "authpassword", "privpassword")
	a.wrongMsgID = true
	c := newClient(t, SHA256, true, "authpassword", "privpassword", 2, 200*time.Millisecond)
	if err := c.Inform(context.Background(), a.addr(), "1.3.6.1.4.1.32473.10.0.1", testBinds); !errors.Is(err, ErrNoAnswer) {
		t.Errorf("a replayed Response confirmed the notification: %v", err)
	}
}

func TestAResponseOfAnotherEngineTimeIsNotTaken(t *testing.T) {
	a := newAgent(t, SHA256, false, "osbc", "authpassword", "")
	a.respSkew = 1000 // the receiver takes the Inform and answers with a time far from its own (a recorded Response, replayed later)
	c := newClient(t, SHA256, false, "authpassword", "", 2, 200*time.Millisecond)
	if err := c.Inform(context.Background(), a.addr(), "1.3.6.1.4.1.32473.10.0.1", testBinds); !errors.Is(err, ErrNoAnswer) {
		t.Errorf("a Response of another time confirmed the notification: %v", err)
	}
}

func TestAReceiverWhoseClockMovedIsLearnedAgain(t *testing.T) {
	a := newAgent(t, SHA256, false, "osbc", "authpassword", "")
	c := newClient(t, SHA256, false, "authpassword", "", 2, 200*time.Millisecond)
	if err := c.Inform(context.Background(), a.addr(), "1.3.6.1.4.1.32473.10.0.1", testBinds); err != nil {
		t.Fatal(err)
	}
	// the receiver's clock is a day away from the one the sender has for it: the report of the time window starts a new discovery, which learns it
	a.mu.Lock()
	a.skew = 24 * time.Hour
	a.mu.Unlock()
	if err := c.Inform(context.Background(), a.addr(), "1.3.6.1.4.1.32473.10.0.1", testBinds); err != nil {
		t.Fatalf("after the receiver's clock moved: %v", err)
	}
}

func TestTheReportOfANewBootIsTakenAtTheLevelWithoutEncryption(t *testing.T) {
	a := newAgent(t, SHA256, true, "osbc", "authpassword", "privpassword")
	c := newClient(t, SHA256, true, "authpassword", "privpassword", 2, time.Second)
	if err := c.Inform(context.Background(), a.addr(), "1.3.6.1.4.1.32473.10.0.1", testBinds); err != nil {
		t.Fatal(err)
	}
	a.mu.Lock()
	a.boots = 9
	a.mu.Unlock()
	if err := c.Inform(context.Background(), a.addr(), "1.3.6.1.4.1.32473.10.0.1", testBinds); err != nil {
		t.Fatalf("after the receiver restarted: %v", err)
	}
	// a Response at that level is not taken: only a report may be below the channel's level
	m := config(SHA256, true)
	s, _ := New(m)
	msg, _ := s.Trap(m.Start, "1.3.6.1.4.1.32473.10.0.1", nil)
	lower, err := parseMessage(msg, &keySet{auth: SHA256, authKey: s.authKey})
	if err == nil {
		t.Errorf("a message below the channel's level was read: %+v", lower)
	}
}

func TestAChannelThatTimedOutLearnsTheReceiverAgain(t *testing.T) {
	a := newAgent(t, SHA256, true, "osbc", "authpassword", "privpassword")
	c := newClient(t, SHA256, true, "authpassword", "privpassword", 2, 150*time.Millisecond)
	if err := c.Inform(context.Background(), a.addr(), "1.3.6.1.4.1.32473.10.0.1", testBinds); err != nil {
		t.Fatal(err)
	}
	a.mu.Lock()
	a.drop = 99
	a.mu.Unlock()
	if err := c.Inform(context.Background(), a.addr(), "1.3.6.1.4.1.32473.10.0.1", testBinds); !errors.Is(err, ErrNoAnswer) {
		t.Fatal(err)
	}
	a.mu.Lock()
	a.drop = 0
	before := a.discoveries
	a.mu.Unlock()
	if err := c.Inform(context.Background(), a.addr(), "1.3.6.1.4.1.32473.10.0.1", testBinds); err != nil {
		t.Fatal(err)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.discoveries != before+1 {
		t.Errorf("the receiver was not asked who it is after a timeout: %d discoveries (was %d)", a.discoveries, before)
	}
}
