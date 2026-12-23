// SPDX-License-Identifier: AGPL-3.0-only

// Package snmpv3 builds SNMPv3 notifications (SNMPv2-Trap PDUs in an SNMPv3 message with the User-based Security Model, RFC 3414) with the Go
// standard library alone: authentication by HMAC-SHA (RFC 3414) or HMAC-SHA-2 (RFC 7860), privacy by AES-128 in CFB mode (RFC 3826). There is no
// MD5, no DES and no message without authentication. A trap is sent by its authoritative engine, so the receiver is told this sender's engine ID
// and user (and their keys) beforehand.
package snmpv3

import (
	"crypto/aes"
	"crypto/hmac"
	"crypto/sha1" //nolint:gosec // HMAC-SHA-1 is the authentication of RFC 3414, a sound MAC; offered for receivers that have no SHA-2
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"fmt"
	"hash"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Auth is an authentication protocol.
type Auth string

// The authentication protocols: the hash of the HMAC, which also localizes the keys.
const (
	SHA1   Auth = "sha1"
	SHA224 Auth = "sha224"
	SHA256 Auth = "sha256"
	SHA384 Auth = "sha384"
	SHA512 Auth = "sha512"
)

func (a Auth) hash() func() hash.Hash {
	switch a {
	case SHA1:
		return sha1.New
	case SHA224:
		return sha256.New224
	case SHA256:
		return sha256.New
	case SHA384:
		return sha512.New384
	case SHA512:
		return sha512.New
	}
	return nil
}

// macLen is the length of the authentication parameter: RFC 3414 for SHA-1 (12 octets) and RFC 7860 for the SHA-2 family.
func (a Auth) macLen() int {
	switch a {
	case SHA1:
		return 12
	case SHA224:
		return 16
	case SHA256:
		return 24
	case SHA384:
		return 32
	case SHA512:
		return 48
	}
	return 0
}

// MinPasswordLen is the shortest password the engine takes (RFC 3414 asks for eight characters).
const MinPasswordLen = 8

// Config is a sender: who it is (engine ID, user), how it signs and hides what it sends, and what its engine counts.
type Config struct {
	EngineID   []byte // 5 to 32 octets, the first bit set (RFC 3411)
	User       string
	Auth       Auth
	AuthPass   []byte
	Priv       bool // AES-128; without it the messages are authenticated but not encrypted
	PrivPass   []byte
	Boots      uint32 // snmpEngineBoots: more with every start of the engine
	Start      time.Time
	Enterprise string // the OID under which the notifications and their objects are defined
	Context    string
}

// Sender builds the messages. It is safe for concurrent use.
type Sender struct {
	cfg     Config
	authKey []byte
	privKey []byte

	mu    sync.Mutex
	salt  uint64
	msgID int32
	reqID int32
}

// New checks the configuration and localizes the keys.
func New(cfg Config) (*Sender, error) {
	if cfg.Auth.hash() == nil {
		return nil, errors.New("snmpv3: the authentication protocol must be sha1, sha224, sha256, sha384 or sha512")
	}
	if n := len(cfg.EngineID); n < 5 || n > 32 || cfg.EngineID[0]&0x80 == 0 {
		return nil, errors.New("snmpv3: the engine ID is 5 to 32 octets with its first bit set")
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
	if cfg.Boots == 0 || cfg.Boots > 1<<31-1 {
		return nil, errors.New("snmpv3: the engine boots count is 1 to 2147483647")
	}
	if cfg.Enterprise == "" {
		return nil, errors.New("snmpv3: an enterprise OID is needed")
	}
	if _, err := encodeOID(cfg.Enterprise); err != nil {
		return nil, fmt.Errorf("snmpv3: the enterprise OID: %w", err)
	}
	s := &Sender{cfg: cfg, authKey: localize(cfg.Auth, cfg.AuthPass, cfg.EngineID)}
	if cfg.Priv {
		s.privKey = localize(cfg.Auth, cfg.PrivPass, cfg.EngineID)[:16] // the first 128 bits (RFC 3826), localized with the hash of the authentication protocol
	}
	// only the localized keys are needed from here on: the passwords do not stay in memory
	for i := range s.cfg.AuthPass {
		s.cfg.AuthPass[i] = 0
	}
	for i := range s.cfg.PrivPass {
		s.cfg.PrivPass[i] = 0
	}
	s.cfg.AuthPass, s.cfg.PrivPass = nil, nil
	var r [24]byte
	if err := fill(r[:]); err != nil {
		return nil, err
	}
	s.salt = beUint64(r[:8])
	s.msgID = int32(beUint64(r[8:16]) & 0x3fffffff)
	s.reqID = int32(beUint64(r[16:24]) & 0x3fffffff)
	return s, nil
}

// masterKey is the first half of the password-to-key of RFC 3414 (A.2.1) with the hash of the protocol: one megabyte made of the password
// repeated is hashed. It does not depend on an engine, so a client that talks to an engine it learns of later keeps it and not the password.
func masterKey(a Auth, password []byte) []byte {
	h := a.hash()()
	const total = 1048576
	// the password goes on repeating through the whole megabyte: the 64-octet blocks do not each begin with it
	buf := make([]byte, 64)
	pos := 0
	for written := 0; written < total; written += 64 {
		for i := range buf {
			buf[i] = password[pos]
			if pos++; pos == len(password) {
				pos = 0
			}
		}
		h.Write(buf)
	}
	return h.Sum(nil)
}

// localizeFrom hashes the master key, the engine ID and the master key again: the key of that engine.
func localizeFrom(a Auth, ku, engineID []byte) []byte {
	h := a.hash()()
	h.Write(ku)
	h.Write(engineID)
	h.Write(ku)
	return h.Sum(nil)
}

func localize(a Auth, password, engineID []byte) []byte {
	return localizeFrom(a, masterKey(a, password), engineID)
}

// ValidOID says whether s is an object identifier this package encodes.
func ValidOID(s string) error {
	_, err := encodeOID(s)
	return err
}

// LocalizedKey is the key of a password for an engine (used by the tests that check the derivation against the standard's examples).
func LocalizedKey(a Auth, password, engineID []byte) []byte { return localize(a, password, engineID) }

// Value is the value of a variable binding.
type Value interface{ encode() []byte }

type str string
type i32 int32
type u32 uint32
type c32 uint32
type c64 uint64
type ticks uint32
type objID string

// String is an OCTET STRING.
func String(s string) Value { return str(s) }

// Integer is an INTEGER (Integer32).
func Integer(v int32) Value { return i32(v) }

// Counter32 is a counter that wraps at 2^32.
func Counter32(v uint32) Value { return c32(v) }

// Counter64 is a counter of 64 bits.
func Counter64(v uint64) Value { return c64(v) }

// Unsigned is a Gauge32 (Unsigned32).
func Unsigned(v uint32) Value { return u32(v) }

// TimeTicks is hundredths of a second.
func TimeTicks(v uint32) Value { return ticks(v) }

// OID is an OBJECT IDENTIFIER value.
func OID(s string) Value { return objID(s) }

func (v str) encode() []byte   { return tlv(0x04, []byte(v)) }
func (v i32) encode() []byte   { return integer(int64(v)) }
func (v c32) encode() []byte   { return tlv(0x41, unsignedBytes(uint64(v))) }
func (v c64) encode() []byte   { return tlv(0x46, unsignedBytes(uint64(v))) }
func (v u32) encode() []byte   { return tlv(0x42, unsignedBytes(uint64(v))) }
func (v ticks) encode() []byte { return tlv(0x43, unsignedBytes(uint64(v))) }
func (v objID) encode() []byte {
	b, err := encodeOID(string(v))
	if err != nil {
		b = []byte{0x2b} // 1.3: never reached for a value that was checked
	}
	return tlv(0x06, b)
}

// Tag is the first octet of a value on the wire: its type.
func Tag(v Value) byte { return v.encode()[0] }

// VarBind is a name and a value.
type VarBind struct {
	OID   string
	Value Value
}

// encodeBinds encodes the variable bindings.
func encodeBinds(all []VarBind) ([]byte, error) {
	var vbs []byte
	for _, b := range all {
		o, err := encodeOID(b.OID)
		if err != nil {
			return nil, fmt.Errorf("snmpv3: %q: %w", b.OID, err)
		}
		if oo, ok := b.Value.(objID); ok {
			if _, err := encodeOID(string(oo)); err != nil {
				return nil, fmt.Errorf("snmpv3: %q: %w", string(oo), err)
			}
		}
		vbs = append(vbs, tlv(0x30, append(tlv(0x06, o), b.Value.encode()...))...)
	}
	return vbs, nil
}

// Trap builds one SNMPv3 message holding an SNMPv2-Trap PDU: sysUpTime.0, snmpTrapOID.0 and the given bindings.
func (s *Sender) Trap(now time.Time, trapOID string, binds []VarBind) ([]byte, error) {
	all := []VarBind{
		{OID: "1.3.6.1.2.1.1.3.0", Value: TimeTicks(centis(now.Sub(s.cfg.Start)))},
		{OID: "1.3.6.1.6.3.1.1.4.1.0", Value: OID(trapOID)},
	}
	all = append(all, binds...)
	vbs, err := encodeBinds(all)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	s.reqID = s.reqID%0x7fffffff + 1
	s.msgID = s.msgID%0x7fffffff + 1
	reqID, msgID := s.reqID, s.msgID
	s.salt++
	salt := s.salt
	s.mu.Unlock()

	engineTime := uint32(0)
	if d := now.Sub(s.cfg.Start); d > 0 {
		engineTime = uint32(d / time.Second & 0x7fffffff) // snmpEngineTime wraps at 2^31-1 (RFC 3414)
	}
	return encodeMessage(msgParams{msgID: msgID, engineID: s.cfg.EngineID, boots: s.cfg.Boots, etime: engineTime, user: s.cfg.User, auth: s.cfg.Auth, authKey: s.authKey,
		privKey: s.privKey, salt: salt, ctxEngine: s.cfg.EngineID, ctxName: s.cfg.Context,
		pdu: tlv(0xa7, cat(integer(int64(reqID)), integer(0), integer(0), tlv(0x30, vbs)))}) // not reportable: a trap is not answered
}

// msgParams is everything of a message.
type msgParams struct {
	msgID      int32
	reportable bool
	engineID   []byte // the authoritative engine of the message
	boots      uint32
	etime      uint32
	user       string
	auth       Auth
	authKey    []byte // none: not authenticated (only the discovery of an engine is)
	privKey    []byte // none: not encrypted
	salt       uint64
	ctxEngine  []byte
	ctxName    string
	pdu        []byte
	maxSize    int64 // the largest message the sender takes; 0 is the largest there is
}

// encodeMessage builds the SNMPv3 message: the header, the user-based security parameters (with the HMAC over the whole message, computed with the
// authentication parameter zeroed) and the scoped PDU, encrypted when there is a privacy key.
func encodeMessage(p msgParams) ([]byte, error) {
	scoped := tlv(0x30, cat(tlv(0x04, p.ctxEngine), tlv(0x04, []byte(p.ctxName)), p.pdu))
	var flags byte
	macLen := 0
	if p.authKey != nil {
		flags |= 0x01
		macLen = p.auth.macLen()
	}
	if p.reportable {
		flags |= 0x04
	}
	if p.maxSize == 0 {
		p.maxSize = 65507
	}
	var msgData, privParams []byte
	if p.privKey != nil {
		if p.authKey == nil {
			return nil, errors.New("snmpv3: encryption without authentication")
		}
		flags |= 0x02
		privParams = beBytes64(p.salt)
		iv := make([]byte, 16)
		putBE32(iv[0:], p.boots)
		putBE32(iv[4:], p.etime)
		copy(iv[8:], privParams)
		enc, err := cfb128Encrypt(p.privKey, iv, scoped)
		if err != nil {
			return nil, err
		}
		msgData = tlv(0x04, enc)
	} else {
		msgData = scoped
	}
	build := func(authParams []byte) []byte {
		usm := tlv(0x30, cat(tlv(0x04, p.engineID), integer(int64(p.boots)), integer(int64(p.etime)), tlv(0x04, []byte(p.user)), tlv(0x04, authParams), tlv(0x04, privParams)))
		global := tlv(0x30, cat(integer(int64(p.msgID)), integer(p.maxSize), tlv(0x04, []byte{flags}), integer(3)))
		return tlv(0x30, cat(integer(3), global, tlv(0x04, usm), msgData))
	}
	if p.authKey == nil {
		return build(nil), nil
	}
	m := hmac.New(p.auth.hash(), p.authKey)
	m.Write(build(make([]byte, macLen)))
	return build(m.Sum(nil)[:macLen]), nil
}

// cfb128Encrypt is AES in cipher feedback mode with a 128-bit segment (RFC 3826). (The standard library's CFB is deprecated.)
func cfb128Encrypt(key, iv, plain []byte) ([]byte, error) {
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(plain))
	reg := append([]byte(nil), iv...)
	ks := make([]byte, 16)
	for i := 0; i < len(plain); i += 16 {
		blk.Encrypt(ks, reg)
		n := len(plain) - i
		if n > 16 {
			n = 16
		}
		for j := 0; j < n; j++ {
			out[i+j] = plain[i+j] ^ ks[j]
		}
		copy(reg, out[i:i+n]) // a full segment is the next register; the last may be short and is not used again
	}
	return out, nil
}

func centis(d time.Duration) uint32 {
	if d < 0 {
		return 0
	}
	return uint32(int64(d/(10*time.Millisecond)) & 0xffffffff) // sysUpTime wraps at 2^32
}

// ---- BER ----------------------------------------------------------------------------------------

func tlv(tag byte, content []byte) []byte {
	out := []byte{tag}
	n := len(content)
	switch {
	case n < 0x80:
		out = append(out, byte(n))
	case n < 0x100:
		out = append(out, 0x81, byte(n))
	case n < 0x10000:
		out = append(out, 0x82, byte(n>>8&0xff), byte(n&0xff))
	default:
		out = append(out, 0x83, byte(n>>16&0xff), byte(n>>8&0xff), byte(n&0xff))
	}
	return append(out, content...)
}

func cat(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

// integer is an INTEGER in the shortest two's complement form.
func integer(v int64) []byte {
	var b []byte
	for {
		b = append([]byte{byte(v & 0xff)}, b...)
		v >>= 8
		if (v == 0 && b[0]&0x80 == 0) || (v == -1 && b[0]&0x80 != 0) {
			break
		}
	}
	return tlv(0x02, b)
}

// unsignedBytes is the content of an unsigned application type: the shortest big-endian form with a leading zero when the top bit would be set.
func unsignedBytes(v uint64) []byte {
	var b []byte
	for {
		b = append([]byte{byte(v)}, b...)
		v >>= 8
		if v == 0 {
			break
		}
	}
	if b[0]&0x80 != 0 {
		b = append([]byte{0}, b...)
	}
	return b
}

// encodeOID is the content of an OBJECT IDENTIFIER from its dotted form.
func encodeOID(s string) ([]byte, error) {
	parts := strings.Split(s, ".")
	if len(parts) < 2 {
		return nil, errors.New("an OID has at least two arcs")
	}
	arcs := make([]uint64, len(parts))
	for i, p := range parts {
		n, err := strconv.ParseUint(p, 10, 32)
		if err != nil || (len(p) > 1 && p[0] == '0') {
			return nil, fmt.Errorf("%q is not an arc", p)
		}
		arcs[i] = n
	}
	if arcs[0] > 2 || (arcs[0] < 2 && arcs[1] > 39) {
		return nil, errors.New("the first two arcs are out of range")
	}
	var out []byte
	for i, a := range append([]uint64{arcs[0]*40 + arcs[1]}, arcs[2:]...) {
		_ = i
		var tmp []byte
		tmp = append(tmp, byte(a&0x7f))
		for a >>= 7; a > 0; a >>= 7 {
			tmp = append(tmp, byte(a&0x7f)|0x80)
		}
		for j := len(tmp) - 1; j >= 0; j-- {
			out = append(out, tmp[j])
		}
	}
	return out, nil
}

func putBE32(b []byte, v uint32) {
	b[0], b[1], b[2], b[3] = byte(v>>24&0xff), byte(v>>16&0xff), byte(v>>8&0xff), byte(v&0xff)
}

func beUint64(b []byte) uint64 {
	var v uint64
	for _, x := range b[:8] {
		v = v<<8 | uint64(x)
	}
	return v
}

func beBytes64(v uint64) []byte {
	b := make([]byte, 8)
	for i := 7; i >= 0; i-- {
		b[i] = byte(v)
		v >>= 8
	}
	return b
}
