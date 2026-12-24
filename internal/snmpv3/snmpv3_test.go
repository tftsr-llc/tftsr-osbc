// SPDX-License-Identifier: AGPL-3.0-only

package snmpv3

import (
	"bytes"
	"crypto/aes"
	"crypto/hmac"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"
)

// RFC 3414, appendix A.3.2: the localized key of the password "maplesyrup" for the engine 000000000000000000000002 with SHA-1.
func TestTheKeyIsLocalizedAsTheStandardShows(t *testing.T) {
	got := LocalizedKey(SHA1, []byte("maplesyrup"), []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2})
	if hex.EncodeToString(got) != "6695febc9288e36282235fc7151f128497b38f3f" {
		t.Errorf("%x", got)
	}
}

// ---- a reader of the messages, to check what is built ----------------------------------------------

func readTLV(b []byte) (tag byte, content, rest []byte, err error) {
	if len(b) < 2 {
		return 0, nil, nil, errors.New("short")
	}
	tag = b[0]
	n, off := int(b[1]), 2
	if b[1]&0x80 != 0 {
		k := int(b[1] & 0x7f)
		if k == 0 || k > 3 || len(b) < 2+k {
			return 0, nil, nil, errors.New("bad length")
		}
		n = 0
		for _, x := range b[2 : 2+k] {
			n = n<<8 | int(x)
		}
		off = 2 + k
	}
	if len(b) < off+n {
		return 0, nil, nil, errors.New("truncated")
	}
	return tag, b[off : off+n], b[off+n:], nil
}

func mustTLV(t *testing.T, b []byte, want byte) (content, rest []byte) {
	t.Helper()
	tag, c, r, err := readTLV(b)
	if err != nil || tag != want {
		t.Fatalf("tag %#x (want %#x): %v", tag, want, err)
	}
	return c, r
}

func asInt(t *testing.T, b []byte) (int64, []byte) {
	t.Helper()
	c, rest := mustTLV(t, b, 0x02)
	v := int64(0)
	if c[0]&0x80 != 0 {
		v = -1
	}
	for _, x := range c {
		v = v<<8 | int64(x)
	}
	return v, rest
}

func testCFBDecrypt(t *testing.T, key, iv, ct []byte) []byte {
	t.Helper()
	blk, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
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
	return out
}

type parsed struct {
	flags    byte
	engineID []byte
	boots    int64
	etime    int64
	user     string
	auth     []byte
	priv     []byte
	scoped   []byte
	macOK    bool
}

func parse(t *testing.T, msg []byte, c Config, authKey, privKey []byte) parsed {
	t.Helper()
	var p parsed
	body, rest := mustTLV(t, msg, 0x30)
	if len(rest) != 0 {
		t.Fatal("bytes after the message")
	}
	if v, r := asInt(t, body); v != 3 {
		t.Fatalf("version %d", v)
	} else {
		body = r
	}
	global, body := mustTLV(t, body, 0x30)
	_, g := asInt(t, global)
	_, g = asInt(t, g)
	fl, g := mustTLV(t, g, 0x04)
	p.flags = fl[0]
	if m, _ := asInt(t, g); m != 3 {
		t.Fatalf("security model %d", m)
	}
	secOctets, body := mustTLV(t, body, 0x04)
	usm, _ := mustTLV(t, secOctets, 0x30)
	p.engineID, usm = mustTLV(t, usm, 0x04)
	p.boots, usm = asInt(t, usm)
	p.etime, usm = asInt(t, usm)
	u, usm := mustTLV(t, usm, 0x04)
	p.user = string(u)
	p.auth, usm = mustTLV(t, usm, 0x04)
	p.priv, _ = mustTLV(t, usm, 0x04)
	// the MAC is over the message with the authentication parameter zeroed
	zeroed := bytes.Replace(msg, p.auth, make([]byte, len(p.auth)), 1)
	m := hmac.New(c.Auth.hash(), authKey)
	m.Write(zeroed)
	p.macOK = hmac.Equal(m.Sum(nil)[:c.Auth.macLen()], p.auth)
	if p.flags&0x02 != 0 {
		enc, _ := mustTLV(t, body, 0x04)
		iv := make([]byte, 16)
		putBE32(iv[0:], uint32(p.boots&0xffffffff))
		putBE32(iv[4:], uint32(p.etime&0xffffffff))
		copy(iv[8:], p.priv)
		p.scoped = testCFBDecrypt(t, privKey, iv, enc)
	} else {
		p.scoped, _ = mustTLV(t, body, 0x30)
		p.scoped = tlv(0x30, p.scoped)
	}
	return p
}

func config(auth Auth, priv bool) Config {
	return Config{EngineID: []byte{0x80, 0x00, 0x7e, 0xd9, 0x05, 1, 2, 3, 4, 5, 6, 7, 8}, User: "osbc", Auth: auth, AuthPass: []byte("authpassword"),
		Priv: priv, PrivPass: []byte("privpassword"), Boots: 7, Start: time.Unix(1_000_000, 0), Enterprise: "1.3.6.1.4.1.32473", Context: ""}
}

func TestATrapIsAnAuthenticatedAndEncryptedSNMPv3Message(t *testing.T) {
	for _, a := range []Auth{SHA1, SHA224, SHA256, SHA384, SHA512} {
		for _, priv := range []bool{true, false} {
			c := config(a, priv)
			s, err := New(c)
			if err != nil {
				t.Fatal(err)
			}
			now := c.Start.Add(95*time.Second + 340*time.Millisecond)
			msg, err := s.Trap(now, "1.3.6.1.4.1.32473.10.0.1", []VarBind{{OID: "1.3.6.1.4.1.32473.10.1.1", Value: String("license.grace")}, {OID: "1.3.6.1.4.1.32473.10.1.4", Value: Unsigned(7)}})
			if err != nil {
				t.Fatal(err)
			}
			p := parse(t, msg, c, s.authKey, s.privKey)
			wantFlags := byte(0x01)
			if priv {
				wantFlags |= 0x02
			}
			if p.flags != wantFlags || !bytes.Equal(p.engineID, c.EngineID) || p.boots != 7 || p.etime != 95 || p.user != "osbc" || len(p.auth) != a.macLen() || !p.macOK {
				t.Errorf("%s priv=%v: %+v", a, priv, p)
			}
			if priv && len(p.priv) != 8 || !priv && len(p.priv) != 0 {
				t.Errorf("%s priv=%v: privacy parameter %x", a, priv, p.priv)
			}
			// the scoped PDU: context engine, context name, an SNMPv2-Trap PDU with sysUpTime.0, snmpTrapOID.0 and our two bindings
			body, _ := mustTLV(t, p.scoped, 0x30)
			ce, body := mustTLV(t, body, 0x04)
			_, body = mustTLV(t, body, 0x04)
			pdu, _ := mustTLV(t, body, 0xa7)
			if !bytes.Equal(ce, c.EngineID) {
				t.Errorf("context engine %x", ce)
			}
			_, pdu = asInt(t, pdu)
			es, pdu := asInt(t, pdu)
			ei, pdu := asInt(t, pdu)
			if es != 0 || ei != 0 {
				t.Errorf("error status %d index %d", es, ei)
			}
			vbs, _ := mustTLV(t, pdu, 0x30)
			var names []string
			for len(vbs) > 0 {
				var vb []byte
				vb, vbs = mustTLV(t, vbs, 0x30)
				oid, v := mustTLV(t, vb, 0x06)
				names = append(names, hex.EncodeToString(oid))
				if len(names) == 1 {
					tag, tt, _, _ := readTLV(v)
					if tag != 0x43 || len(tt) != 2 || tt[0] != 0x25 || tt[1] != 0x3e { // 9534 centiseconds
						t.Errorf("sysUpTime %#x %x", tag, tt)
					}
				}
			}
			if len(names) != 4 || names[0] != "2b06010201010300" || names[1] != "2b06010603010104010"+"0" {
				t.Errorf("%v", names)
			}
		}
	}
}

func TestDifferentMessagesHaveDifferentSaltsAndNumbers(t *testing.T) {
	c := config(SHA256, true)
	s, _ := New(c)
	a, _ := s.Trap(c.Start, "1.3.6.1.4.1.32473.10.0.1", nil)
	b, _ := s.Trap(c.Start, "1.3.6.1.4.1.32473.10.0.1", nil)
	pa, pb := parse(t, a, c, s.authKey, s.privKey), parse(t, b, c, s.authKey, s.privKey)
	if bytes.Equal(pa.priv, pb.priv) || bytes.Equal(a, b) {
		t.Error("two messages share a salt")
	}
}

func TestTheConfigurationIsChecked(t *testing.T) {
	base := config(SHA256, true)
	for name, mutate := range map[string]func(*Config){
		"no auth":                        func(c *Config) { c.Auth = "" },
		"md5":                            func(c *Config) { c.Auth = "md5" },
		"a short password":               func(c *Config) { c.AuthPass = []byte("short") },
		"a short priv pass":              func(c *Config) { c.PrivPass = []byte("short") },
		"a short engine ID":              func(c *Config) { c.EngineID = []byte{0x80, 1, 2} },
		"an engine ID for the v1 format": func(c *Config) { c.EngineID[0] = 0x00 },
		"no user":                        func(c *Config) { c.User = "" },
		"a long user":                    func(c *Config) { c.User = strings.Repeat("u", 33) },
		"no boots":                       func(c *Config) { c.Boots = 0 },
		"a bad enterprise":               func(c *Config) { c.Enterprise = "1.3.6.1.x" },
	} {
		c := base
		c.EngineID = append([]byte(nil), base.EngineID...)
		mutate(&c)
		if _, err := New(c); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	// without privacy the privacy password need not be given
	c := base
	c.Priv, c.PrivPass = false, nil
	if _, err := New(c); err != nil {
		t.Error(err)
	}
}

func TestOIDsAreEncodedAndBadOnesRefused(t *testing.T) {
	for oid, want := range map[string]string{"1.3.6.1.2.1.1.3.0": "2b06010201010300", "1.3.6.1.4.1.32473": "2b0601040181fd59", "1.3.6.1.4.1.68265": "2b06010401849529", "2.100.3": "813403"} {
		got, err := encodeOID(oid)
		if err != nil || hex.EncodeToString(got) != want {
			t.Errorf("%s: %x %v", oid, got, err)
		}
	}
	for _, oid := range []string{"", "1", "1..3", "3.1", "1.40", "1.3.-1", "1.3.01", "1.3.4294967296", "a.b"} {
		if _, err := encodeOID(oid); err == nil {
			t.Errorf("%q was accepted", oid)
		}
	}
	s, _ := New(config(SHA256, true))
	if _, err := s.Trap(time.Now(), "1.3.6.1.4.1.32473.10.0.1", []VarBind{{OID: "bad", Value: String("x")}}); err == nil {
		t.Error("a binding with a bad name was built")
	}
	if _, err := s.Trap(time.Now(), "not an oid", nil); err == nil {
		t.Error("a trap with a bad OID was built")
	}
}

func TestAnEngineIDBeginsWithTheEnterpriseNumber(t *testing.T) {
	id, err := NewEngineID("68265")
	if got := hex.EncodeToString(id); err != nil || !strings.HasPrefix(got, "80010aa905") {
		t.Errorf("%s %v", got, err)
	}
}

func TestIntegersAndUnsignedValuesAreEncodedInTheShortestForm(t *testing.T) {
	for v, want := range map[int64]string{0: "020100", 127: "02017f", 128: "02020080", -1: "0201ff", -128: "020180", 65507: "020300ffe3", 1 << 30: "020440000000"} {
		if got := hex.EncodeToString(integer(v)); got != want {
			t.Errorf("%d: %s, want %s", v, got, want)
		}
	}
	for v, want := range map[uint64]string{0: "00", 127: "7f", 128: "0080", 4294967295: "00ffffffff"} {
		if got := hex.EncodeToString(unsignedBytes(v)); got != want {
			t.Errorf("%d: %s, want %s", v, got, want)
		}
	}
}

// Localized keys of "maplesyrup" for the engine 00..02, captured from this implementation after it matched net-snmp's snmptrapd for every protocol.
func TestSHA2KeyLocalizationIsStable(t *testing.T) {
	engine := []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2}
	for a, want := range map[Auth]string{
		SHA224: "0bd8827c6e29f8065e08e09237f177e410f69b90e1782be682075674",
		SHA256: "8982e0e549e866db361a6b625d84cccc11162d453ee8ce3a6445c2d6776f0f8b",
		SHA384: "3b298f16164a11184279d5432bf169e2d2a48307de02b3d3f7e2b4f36eb6f0455a53689a3937eea07319a633d2ccba78",
		SHA512: "22a5a36cedfcc085807a128d7bc6c2382167ad6c0dbc5fdff856740f3d84c099ad1ea87a8db096714d9788bd544047c9021e4229ce27e4c0a69250adfcffbb0b",
	} {
		if got := hex.EncodeToString(LocalizedKey(a, []byte("maplesyrup"), engine)); got != want {
			t.Errorf("%s: %s", a, got)
		}
	}
}
