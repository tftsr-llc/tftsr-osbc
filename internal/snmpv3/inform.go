// SPDX-License-Identifier: AGPL-3.0-only

package snmpv3

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/hmac"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"syscall"
	"time"
)

// An INFORM is a notification the receiver confirms: the sender sends an InformRequest and waits for the Response, sending it again when none comes.
// Unlike a trap, the receiver is the authoritative engine (RFC 3411): its engine ID, its boots and its time are in the message, and the keys are
// localized to its engine ID, so the sender first asks the receiver who it is (RFC 3414, section 4: a message with no engine ID, to which the receiver
// answers with a Report) and sets its clock by the answer.

// Standard values of the SNMP-USER-BASED-SM-MIB and the PDU types the exchange uses.
const (
	pduGet      = 0xa0
	pduResponse = 0xa2
	pduInform   = 0xa6
	pduReport   = 0xa8

	oidUnsupportedSecLevel = "1.3.6.1.6.3.15.1.1.1.0"
	oidNotInTimeWindow     = "1.3.6.1.6.3.15.1.1.2.0"
	oidUnknownUserName     = "1.3.6.1.6.3.15.1.1.3.0"
	oidUnknownEngineID     = "1.3.6.1.6.3.15.1.1.4.0"
	oidWrongDigest         = "1.3.6.1.6.3.15.1.1.5.0"
	oidDecryptionError     = "1.3.6.1.6.3.15.1.1.6.0"
)

// ErrNoAnswer is the error when the receiver did not confirm the notification in any of the tries.
var ErrNoAnswer = errors.New("snmpv3: the receiver did not answer")

// ResponseError is an answer in which the receiver says it could not take the notification (the error status of the Response PDU).
type ResponseError struct{ Status int64 }

func (e *ResponseError) Error() string {
	return fmt.Sprintf("snmpv3: the receiver refused the notification (error status %d)", e.Status)
}

// ReportError is a Report in which the receiver says why it did not take the message: the user is not known to it, the digest or the privacy
// does not match its keys, or the security level is not the one it has for the user.
type ReportError struct{ Name string }

func (e *ReportError) Error() string {
	return "snmpv3: the receiver does not accept the message: " + e.Name + " (its user, passwords and protocols must be those of the channel)"
}

var reportNames = map[string]string{
	oidUnsupportedSecLevel: "usmStatsUnsupportedSecLevels",
	oidUnknownUserName:     "usmStatsUnknownUserNames",
	oidWrongDigest:         "usmStatsWrongDigests",
	oidDecryptionError:     "usmStatsDecryptionErrors",
}

// ClientConfig is a sender of confirmed notifications.
type ClientConfig struct {
	User     string
	Auth     Auth
	AuthPass []byte
	Priv     bool
	PrivPass []byte
	Start    time.Time     // when the process started: sysUpTime counts from it
	Context  string        // the context name
	Timeout  time.Duration // how long to wait for an answer before sending again (default 5 s)
	Tries    int           // how many times to send (default 3)
}

type remoteEngine struct {
	id      []byte
	boots   uint32
	etime   uint32 // its engine time when we learned it
	at      time.Time
	authKey []byte
	privKey []byte
}

// Client sends INFORMs. It is safe for concurrent use; the notifications go one at a time.
type Client struct {
	cfg    ClientConfig
	ku, kp []byte

	mu     sync.Mutex
	remote *remoteEngine
	salt   uint64
	msgID  int32
	reqID  int32
}

// NewClient checks the configuration and derives the master keys; the passwords are cleared and not kept.
func NewClient(cfg ClientConfig) (*Client, error) {
	if cfg.Auth.hash() == nil {
		return nil, errors.New("snmpv3: the authentication protocol must be sha1, sha224, sha256, sha384 or sha512")
	}
	if cfg.User == "" || len(cfg.User) > 32 {
		return nil, errors.New("snmpv3: the user name is 1 to 32 characters")
	}
	if len(cfg.AuthPass) < MinPasswordLen {
		return nil, fmt.Errorf("snmpv3: the authentication password is at least %d characters", MinPasswordLen)
	}
	if cfg.Priv && len(cfg.PrivPass) < MinPasswordLen {
		return nil, fmt.Errorf("snmpv3: the privacy password is at least %d characters", MinPasswordLen)
	}
	if !cfg.Priv && len(cfg.PrivPass) != 0 {
		return nil, errors.New("snmpv3: a privacy password without privacy")
	}
	if cfg.Timeout < 0 || cfg.Tries < 0 || cfg.Tries > 10 {
		return nil, errors.New("snmpv3: the timeout and the number of tries are positive (at most 10 tries)")
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = 5 * time.Second
	}
	if cfg.Tries == 0 {
		cfg.Tries = 3
	}
	c := &Client{cfg: cfg, ku: masterKey(cfg.Auth, cfg.AuthPass)}
	if cfg.Priv {
		c.kp = masterKey(cfg.Auth, cfg.PrivPass)
	}
	for i := range cfg.AuthPass {
		cfg.AuthPass[i] = 0
	}
	for i := range cfg.PrivPass {
		cfg.PrivPass[i] = 0
	}
	c.cfg.AuthPass, c.cfg.PrivPass = nil, nil
	var r [24]byte
	if err := fill(r[:]); err != nil {
		return nil, err
	}
	c.salt = beUint64(r[:8])
	c.msgID = int32(beUint64(r[8:16]) & 0x3fffffff)
	c.reqID = int32(beUint64(r[16:24]) & 0x3fffffff)
	return c, nil
}

// Inform sends the notification to the receiver at addr (host:port, UDP) and returns when the receiver has confirmed it. When the receiver says its
// clock or its identity is not what the sender has (it restarted, or the sender's idea of its time drifted), the sender asks again who it is and sends
// again.
func (c *Client) Inform(ctx context.Context, addr, trapOID string, binds []VarBind) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	var d net.Dialer
	conn, err := d.DialContext(ctx, "udp", addr)
	if err != nil {
		return fmt.Errorf("reaching the receiver: %w", err)
	}
	defer func() { _ = conn.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stop()
	for round := 0; round < 3; round++ {
		if c.remote == nil {
			if err := c.discover(ctx, conn); err != nil {
				return err
			}
		}
		err := c.informOnce(ctx, conn, trapOID, binds)
		var rs *resync
		if errors.As(err, &rs) {
			c.remote = nil
			continue
		}
		if errors.Is(err, ErrNoAnswer) {
			c.remote = nil // the receiver may have restarted in a way that leaves no report to say so: learn it again at the next one
		}
		return err
	}
	return errors.New("snmpv3: the receiver keeps saying that its engine is not the one the sender knows")
}

type resync struct{}

func (*resync) Error() string { return "the receiver's engine changed" }

// estimate is the receiver's engine time now, as far as the sender can tell.
func (r *remoteEngine) estimate(now time.Time) uint32 {
	return uint32((int64(r.etime) + int64(now.Sub(r.at)/time.Second)) & 0x7fffffff)
}

func absDiff32(a, b uint32) uint32 {
	if a > b {
		return a - b
	}
	return b - a
}

func (c *Client) next() (msgID, reqID int32, salt uint64) {
	c.msgID = c.msgID%0x7fffffff + 1
	c.reqID = c.reqID%0x7fffffff + 1
	c.salt++
	return c.msgID, c.reqID, c.salt
}

// discover asks the receiver for its engine ID, boots and time with a message that has none of them (RFC 3414, 4).
func (c *Client) discover(ctx context.Context, conn net.Conn) error {
	msgID, reqID, _ := c.next()
	req, err := encodeMessage(msgParams{msgID: msgID, reportable: true, user: "", pdu: tlv(pduGet, cat(integer(int64(reqID)), integer(0), integer(0), tlv(0x30, nil)))})
	if err != nil {
		return err
	}
	in, err := c.exchange(ctx, conn, req, func(m []byte) (*inbound, bool) {
		in, err := parseMessage(m, nil)
		return in, err == nil && !in.Authenticated && in.PDUTag == pduReport && in.MsgID == int64(msgID) && len(in.EngineID) >= 5 && len(in.EngineID) <= 32
	})
	if err != nil {
		return err
	}
	if in.Boots == 0 || in.Boots >= 1<<31-1 {
		return errors.New("snmpv3: the receiver's engine boots count is not usable")
	}
	r := &remoteEngine{id: in.EngineID, boots: in.Boots, etime: in.Time, at: time.Now(), authKey: localizeFrom(c.cfg.Auth, c.ku, in.EngineID)}
	if c.cfg.Priv {
		r.privKey = localizeFrom(c.cfg.Auth, c.kp, in.EngineID)[:16]
	}
	c.remote = r
	return nil
}

func (c *Client) informOnce(ctx context.Context, conn net.Conn, trapOID string, binds []VarBind) error {
	now := time.Now()
	r := c.remote
	all := append([]VarBind{{OID: "1.3.6.1.2.1.1.3.0", Value: TimeTicks(centis(now.Sub(c.cfg.Start)))}, {OID: "1.3.6.1.6.3.1.1.4.1.0", Value: OID(trapOID)}}, binds...)
	vbs, err := encodeBinds(all)
	if err != nil {
		return err
	}
	msgID, reqID, salt := c.next()
	etime := r.estimate(now)
	req, err := encodeMessage(msgParams{msgID: msgID, reportable: true, engineID: r.id, boots: r.boots, etime: etime, user: c.cfg.User, auth: c.cfg.Auth, authKey: r.authKey,
		privKey: r.privKey, salt: salt, ctxEngine: r.id, ctxName: c.cfg.Context, pdu: tlv(pduInform, cat(integer(int64(reqID)), integer(0), integer(0), tlv(0x30, vbs)))})
	if err != nil {
		return err
	}
	keys := &keySet{auth: c.cfg.Auth, authKey: r.authKey, privKey: r.privKey}
	in, err := c.exchange(ctx, conn, req, func(m []byte) (*inbound, bool) {
		in, err := parseMessage(m, keys)
		if err != nil {
			return nil, false // not for us, forged or damaged: the wait goes on
		}
		switch in.PDUTag {
		case pduResponse:
			// a Response is this one's: authenticated, the message and the request it answers, the receiver's engine and boots, and a time near the
			// one the receiver has now (a recorded Response, replayed, fails one of them; a margin for the whole-second clocks and the resends)
			return in, in.Authenticated && in.ReqID == int64(reqID) && in.MsgID == int64(msgID) && bytes.Equal(in.EngineID, r.id) && in.Boots == r.boots &&
				absDiff32(in.Time, r.estimate(time.Now())) <= 150+2+uint32(c.cfg.Tries&0xff)*uint32(c.cfg.Timeout/time.Second&0xffff)
		case pduReport:
			return in, in.MsgID == int64(msgID)
		}
		return nil, false
	})
	if err != nil {
		return err
	}
	if in.PDUTag == pduResponse {
		if in.ErrStatus != 0 {
			return &ResponseError{Status: in.ErrStatus}
		}
		return nil
	}
	if len(in.Binds) == 0 {
		return errors.New("snmpv3: the receiver sent an empty report")
	}
	switch o := in.Binds[0].OID; o {
	case oidNotInTimeWindow, oidUnknownEngineID:
		return &resync{}
	default:
		name := reportNames[o]
		if name == "" {
			name = "an unknown report"
			if len(o) <= 64 {
				name = o
			}
		}
		return &ReportError{Name: name}
	}
}

// exchange sends the request, waits for an answer the match function takes, and sends the same bytes again at each timeout.
func (c *Client) exchange(ctx context.Context, conn net.Conn, req []byte, match func([]byte) (*inbound, bool)) (*inbound, error) {
	buf := make([]byte, 65535)
	for try := 0; try < c.cfg.Tries; try++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
		if _, err := conn.Write(req); err != nil {
			return nil, fmt.Errorf("sending to the receiver: %w", err)
		}
		deadline := time.Now().Add(c.cfg.Timeout)
		if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
			deadline = d
		}
		for {
			_ = conn.SetReadDeadline(deadline)
			if err := ctx.Err(); err != nil { // a cancellation that came between the check and the deadline above
				return nil, err
			}
			n, err := conn.Read(buf)
			if err != nil {
				if ctx.Err() != nil {
					return nil, ctx.Err()
				}
				var ne net.Error
				if errors.As(err, &ne) && ne.Timeout() {
					break // send it again
				}
				// a refused connection (an ICMP port unreachable) is an answer of a kind: nobody listens, and waiting will not change it
				if errors.Is(err, syscall.ECONNREFUSED) {
					return nil, fmt.Errorf("the receiver is not listening: %w", err)
				}
				return nil, err
			}
			if in, ok := match(buf[:n]); ok {
				return in, nil
			}
		}
	}
	return nil, fmt.Errorf("%w (%d tries of %s)", ErrNoAnswer, c.cfg.Tries, c.cfg.Timeout)
}

// ---- reading a message ------------------------------------------------------------------------------

// keySet is what a message is checked and opened with.
type keySet struct {
	auth    Auth
	authKey []byte
	privKey []byte
}

type inBind struct {
	OID string
	Tag byte
}

// inbound is a message read: Authenticated says its HMAC was checked with the keys (and, when they include a privacy key, that it was encrypted).
type inbound struct {
	MsgID         int64
	Flags         byte
	EngineID      []byte
	Boots         uint32
	Time          uint32
	User          string
	Authenticated bool
	ContextEngine []byte
	PDUTag        byte
	ReqID         int64
	ErrStatus     int64
	ErrIndex      int64
	Binds         []inBind
}

var errBadDigest = errors.New("snmpv3: the message's digest is wrong")

// berNext reads one element: its tag, its content and what follows.
func berNext(b []byte) (tag byte, content, rest []byte, err error) {
	if len(b) < 2 {
		return 0, nil, nil, errors.New("snmpv3: a short element")
	}
	tag = b[0]
	n, off := int(b[1]), 2
	if b[1]&0x80 != 0 {
		k := int(b[1] & 0x7f)
		if k == 0 || k > 3 || len(b) < 2+k {
			return 0, nil, nil, errors.New("snmpv3: a bad length")
		}
		n = 0
		for _, x := range b[2 : 2+k] {
			n = n<<8 | int(x)
		}
		off = 2 + k
	}
	if n < 0 || len(b) < off+n {
		return 0, nil, nil, errors.New("snmpv3: a truncated element")
	}
	return tag, b[off : off+n], b[off+n:], nil
}

func berWant(b []byte, want byte) (content, rest []byte, err error) {
	tag, c, r, err := berNext(b)
	if err != nil {
		return nil, nil, err
	}
	if tag != want {
		return nil, nil, fmt.Errorf("snmpv3: an element of the type %#x where %#x belongs", tag, want)
	}
	return c, r, nil
}

func berInt(b []byte) (int64, []byte, error) {
	c, rest, err := berWant(b, 0x02)
	if err != nil {
		return 0, nil, err
	}
	if len(c) == 0 || len(c) > 8 {
		return 0, nil, errors.New("snmpv3: an integer of a size not taken")
	}
	v := int64(0)
	if c[0]&0x80 != 0 {
		v = -1
	}
	for _, x := range c {
		v = v<<8 | int64(x)
	}
	return v, rest, nil
}

func decodeOID(b []byte) (string, error) {
	if len(b) == 0 {
		return "", errors.New("snmpv3: an empty OID")
	}
	var sb strings.Builder
	var v uint64
	first := true
	for i, x := range b {
		v = v<<7 | uint64(x&0x7f)
		if v > 1<<32-1 {
			return "", errors.New("snmpv3: an OID arc too large")
		}
		if x&0x80 != 0 {
			if i == len(b)-1 {
				return "", errors.New("snmpv3: a truncated OID")
			}
			continue
		}
		if first {
			a := v / 40
			if a > 2 {
				a = 2
			}
			fmt.Fprintf(&sb, "%d.%d", a, v-a*40)
			first = false
		} else {
			fmt.Fprintf(&sb, ".%d", v)
		}
		v = 0
	}
	return sb.String(), nil
}

// parseMessage reads an SNMPv3 message of the user-based security model. A message with the authentication flag is accepted only with the keys
// and only when its HMAC is right (and, when the keys include a privacy key, only when it is encrypted: a lower level than the sender's is not
// accepted); a message without it is read as it is and says so (Authenticated false), for the discovery of an engine and the reports of errors.
func parseMessage(msg []byte, k *keySet) (*inbound, error) {
	body, rest, err := berWant(msg, 0x30)
	if err != nil || len(rest) != 0 {
		return nil, errors.New("snmpv3: not a message")
	}
	v, body, err := berInt(body)
	if err != nil || v != 3 {
		return nil, errors.New("snmpv3: not version 3")
	}
	global, body, err := berWant(body, 0x30)
	if err != nil {
		return nil, err
	}
	in := &inbound{}
	if in.MsgID, global, err = berInt(global); err != nil {
		return nil, err
	}
	if _, global, err = berInt(global); err != nil {
		return nil, err
	}
	fl, global, err := berWant(global, 0x04)
	if err != nil || len(fl) != 1 {
		return nil, errors.New("snmpv3: bad message flags")
	}
	in.Flags = fl[0]
	if model, _, err := berInt(global); err != nil || model != 3 {
		return nil, errors.New("snmpv3: not the user-based security model")
	}
	sec, body, err := berWant(body, 0x04)
	if err != nil {
		return nil, err
	}
	usm, _, err := berWant(sec, 0x30)
	if err != nil {
		return nil, err
	}
	if in.EngineID, usm, err = berWant(usm, 0x04); err != nil {
		return nil, err
	}
	boots, usm, err := berInt(usm)
	if err != nil || boots < 0 || boots > 1<<31-1 {
		return nil, errors.New("snmpv3: bad engine boots")
	}
	etime, usm, err := berInt(usm)
	if err != nil || etime < 0 || etime > 1<<31-1 {
		return nil, errors.New("snmpv3: bad engine time")
	}
	in.Boots, in.Time = uint32(boots&0x7fffffff), uint32(etime&0x7fffffff)
	user, usm, err := berWant(usm, 0x04)
	if err != nil {
		return nil, err
	}
	in.User = string(user)
	authParams, usm, err := berWant(usm, 0x04)
	if err != nil {
		return nil, err
	}
	privParams, _, err := berWant(usm, 0x04)
	if err != nil {
		return nil, err
	}
	level := in.Flags & 0x03
	var scoped []byte
	lowered := false
	switch level {
	case 0:
		if scoped, _, err = berWant(body, 0x30); err != nil {
			return nil, err
		}
	case 1, 3:
		if k == nil || k.authKey == nil {
			return nil, errors.New("snmpv3: an authenticated message and no keys")
		}
		// a Report of a time window not met is authenticated and not encrypted whatever the request was (RFC 3414, 3.2): below the channel's level
		// only a Report may be, and it is checked below
		lowerOK := level == 1 && k.privKey != nil
		lowered = lowerOK
		if (level == 3) != (k.privKey != nil) && !lowerOK {
			return nil, errors.New("snmpv3: the message's security level is not the channel's")
		}
		if len(authParams) != k.auth.macLen() {
			return nil, errors.New("snmpv3: the authentication parameter has the wrong length")
		}
		// the HMAC is over the message with the authentication parameter zeroed; the parameter is a part of msg, and its place in it is found by the
		// capacity that is left (a slice made by cutting msg keeps the rest of msg's array)
		off := cap(msg) - cap(authParams)
		if off < 0 || off+len(authParams) > len(msg) || !bytes.Equal(msg[off:off+len(authParams)], authParams) {
			return nil, errors.New("snmpv3: cannot place the authentication parameter")
		}
		zeroed := append([]byte(nil), msg...)
		for i := range authParams {
			zeroed[off+i] = 0
		}
		m := hmac.New(k.auth.hash(), k.authKey)
		m.Write(zeroed)
		if !hmac.Equal(m.Sum(nil)[:k.auth.macLen()], authParams) {
			return in, errBadDigest // with what is in the header, so that the answer can name the message
		}
		in.Authenticated = true
		if level == 3 {
			enc, _, err := berWant(body, 0x04)
			if err != nil || len(privParams) != 8 || len(enc) == 0 {
				return nil, errors.New("snmpv3: bad encrypted data")
			}
			iv := make([]byte, 16)
			putBE32(iv[0:], in.Boots)
			putBE32(iv[4:], in.Time)
			copy(iv[8:], privParams)
			plain, err := cfb128Decrypt(k.privKey, iv, enc)
			if err != nil {
				return nil, err
			}
			if scoped, _, err = berWant(plain, 0x30); err != nil {
				return nil, errors.New("snmpv3: the data does not decrypt")
			}
		} else if scoped, _, err = berWant(body, 0x30); err != nil {
			return nil, err
		}
	default:
		return nil, errors.New("snmpv3: encryption without authentication")
	}
	if in.ContextEngine, scoped, err = berWant(scoped, 0x04); err != nil {
		return nil, err
	}
	if _, scoped, err = berWant(scoped, 0x04); err != nil {
		return nil, err
	}
	tag, pdu, _, err := berNext(scoped)
	if err != nil {
		return nil, err
	}
	in.PDUTag = tag
	if lowered && tag != pduReport {
		return nil, errors.New("snmpv3: the message's security level is not the channel's")
	}
	if in.ReqID, pdu, err = berInt(pdu); err != nil {
		return nil, err
	}
	if in.ErrStatus, pdu, err = berInt(pdu); err != nil {
		return nil, err
	}
	if in.ErrIndex, pdu, err = berInt(pdu); err != nil {
		return nil, err
	}
	vbs, _, err := berWant(pdu, 0x30)
	if err != nil {
		return nil, err
	}
	for len(vbs) > 0 && len(in.Binds) < 64 {
		var vb []byte
		if vb, vbs, err = berWant(vbs, 0x30); err != nil {
			return nil, err
		}
		oid, val, err := berWant(vb, 0x06)
		if err != nil {
			return nil, err
		}
		name, err := decodeOID(oid)
		if err != nil {
			return nil, err
		}
		vtag, _, _, err := berNext(val)
		if err != nil {
			return nil, err
		}
		in.Binds = append(in.Binds, inBind{OID: name, Tag: vtag})
	}
	return in, nil
}

// cfb128Decrypt is the inverse of cfb128Encrypt: the register takes the cipher text.
func cfb128Decrypt(key, iv, ct []byte) ([]byte, error) {
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(ct))
	reg := append([]byte(nil), iv...)
	ks := make([]byte, 16)
	for i := 0; i < len(ct); i += 16 {
		blk.Encrypt(ks, reg)
		n := len(ct) - i
		if n > 16 {
			n = 16
		}
		for j := 0; j < n; j++ {
			out[i+j] = ct[i+j] ^ ks[j]
		}
		copy(reg, ct[i:i+n])
	}
	return out, nil
}
