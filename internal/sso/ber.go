// SPDX-License-Identifier: AGPL-3.0-only

// Package sso is single sign-on for the management plane (docs/SSO.md): OpenID Connect (authorization code flow with PKCE) and LDAP/AD
// (simple bind). It holds the settings, checks what the provider says, and maps it to one of the roles; the API layer starts the
// session. The LDAP client is hand-written (BER, simple bind and search only): the program uses the standard library alone.
package sso

import (
	"errors"
	"fmt"
	"io"
)

// BER (ITU-T X.690) as far as LDAP v3 needs it: definite lengths, tags below 31. Everything read is bounds-checked: a length that is not
// inside the bytes at hand, an indefinite length and a long tag are errors.

const (
	tagInteger     = 0x02
	tagOctetString = 0x04
	tagBoolean     = 0x01
	tagEnumerated  = 0x0a
	tagSequence    = 0x30
	tagSet         = 0x31
)

var errBER = errors.New("sso: malformed BER")

func berLen(n int) []byte {
	switch {
	case n < 0x80:
		return []byte{byte(n & 0x7f)}
	case n < 0x100:
		return []byte{0x81, byte(n & 0xff)}
	case n < 0x10000:
		return []byte{0x82, byte(n >> 8 & 0xff), byte(n & 0xff)}
	case n < 0x1000000:
		return []byte{0x83, byte(n >> 16 & 0xff), byte(n >> 8 & 0xff), byte(n & 0xff)}
	}
	return []byte{0x84, byte(n >> 24 & 0xff), byte(n >> 16 & 0xff), byte(n >> 8 & 0xff), byte(n & 0xff)}
}

func tlv(tag byte, content []byte) []byte {
	l := berLen(len(content))
	out := make([]byte, 0, 1+len(l)+len(content))
	out = append(out, tag)
	out = append(out, l...)
	return append(out, content...)
}

func cat(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

func berInt(tag byte, v int) []byte {
	if v == 0 {
		return tlv(tag, []byte{0})
	}
	var b []byte
	for x := v; x != 0 && x != -1; x >>= 8 {
		b = append([]byte{byte(x & 0xff)}, b...)
	}
	if v > 0 && b[0]&0x80 != 0 {
		b = append([]byte{0}, b...)
	}
	if v < 0 && b[0]&0x80 == 0 {
		b = append([]byte{0xff}, b...)
	}
	return tlv(tag, b)
}

func berStr(s string) []byte { return tlv(tagOctetString, []byte(s)) }

func berBool(v bool) []byte {
	if v {
		return tlv(tagBoolean, []byte{0xff})
	}
	return tlv(tagBoolean, []byte{0})
}

// readTLV splits one element off the front of b.
func readTLV(b []byte) (tag byte, content, rest []byte, err error) {
	if len(b) < 2 {
		return 0, nil, nil, errBER
	}
	tag = b[0]
	if tag&0x1f == 0x1f {
		return 0, nil, nil, fmt.Errorf("%w: long tag", errBER)
	}
	n := int(b[1])
	off := 2
	if n&0x80 != 0 {
		k := n & 0x7f
		if k == 0 || k > 4 || len(b) < 2+k {
			return 0, nil, nil, fmt.Errorf("%w: length", errBER)
		}
		n = 0
		for _, c := range b[2 : 2+k] {
			n = n<<8 | int(c)
		}
		off = 2 + k
	}
	if n < 0 || n > len(b)-off {
		return 0, nil, nil, fmt.Errorf("%w: length beyond the data", errBER)
	}
	return tag, b[off : off+n], b[off+n:], nil
}

// expect reads one element that must have the tag.
func expect(b []byte, tag byte) (content, rest []byte, err error) {
	t, c, r, err := readTLV(b)
	if err != nil {
		return nil, nil, err
	}
	if t != tag {
		return nil, nil, fmt.Errorf("%w: tag %#x where %#x was expected", errBER, t, tag)
	}
	return c, r, nil
}

func decodeInt(c []byte) (int, error) {
	if len(c) == 0 || len(c) > 4 {
		return 0, fmt.Errorf("%w: integer", errBER)
	}
	v := int(c[0]) - 256*int(c[0]>>7) // the sign of the first octet
	for _, x := range c[1:] {
		v = v<<8 | int(x)
	}
	return v, nil
}

// readMessage reads one LDAPMessage (a SEQUENCE) from r and gives its content. A message larger than max is an error, before it is read.
func readMessage(r io.Reader, max int) ([]byte, error) {
	var head [2]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return nil, err
	}
	if head[0] != tagSequence {
		return nil, fmt.Errorf("%w: not a message", errBER)
	}
	n := int(head[1])
	if n&0x80 != 0 {
		k := n & 0x7f
		if k == 0 || k > 4 {
			return nil, fmt.Errorf("%w: length", errBER)
		}
		lb := make([]byte, k)
		if _, err := io.ReadFull(r, lb); err != nil {
			return nil, err
		}
		n = 0
		for _, c := range lb {
			n = n<<8 | int(c)
		}
	}
	if n < 0 || n > max {
		return nil, fmt.Errorf("sso: an LDAP message of %d bytes is larger than the %d allowed", n, max)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}
