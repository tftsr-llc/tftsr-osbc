// SPDX-License-Identifier: AGPL-3.0-only

package snmpv3

import "errors"

// The reader of the messages an agent takes. They come from the network before anybody is authenticated, so it is strict: every element has the type and the size it
// must have, nothing is left over, every count has a limit, and nothing is allocated by a size the message claims.

const (
	// maxRequest is the largest message the agent reads: RFC 3412 asks for 484 octets at least, and a request holds names and no values.
	maxRequest = 4096
	minMaxSize = 484 // msgMaxSize (RFC 3412)
	maxBinds   = 128
	maxSubIDs  = 128 // RFC 3416
	maxInt31   = 1<<31 - 1
)

var errMalformed = errors.New("snmpv3: a malformed message")

// reader walks over one element's content within a message.
type reader struct {
	b        []byte
	pos, end int
}

// next reads the element at the position, which must have the tag, and gives a reader of its content.
func (r *reader) next(tag byte) (reader, error) {
	if r.end-r.pos < 2 || r.b[r.pos] != tag {
		return reader{}, errMalformed
	}
	n, off := int(r.b[r.pos+1]), r.pos+2
	if n&0x80 != 0 {
		k := n & 0x7f
		if k == 0 || k > 4 || r.end-off < k { // long forms that are not the shortest are usual (net-snmp writes them)
			return reader{}, errMalformed
		}
		n = 0
		for _, x := range r.b[off : off+k] {
			n = n<<8 | int(x)
			if n > len(r.b) {
				return reader{}, errMalformed
			}
		}
		off += k
	}
	if n > r.end-off {
		return reader{}, errMalformed
	}
	r.pos = off + n
	return reader{b: r.b, pos: off, end: off + n}, nil
}

func (r *reader) bytes() []byte { return r.b[r.pos:r.end] }
func (r *reader) done() bool    { return r.pos == r.end }
func (r *reader) tag() byte {
	if r.done() {
		return 0
	}
	return r.b[r.pos]
}

// int31 reads an INTEGER of 0 to 2^31-1.
func (r *reader) int31() (int32, error) {
	v, err := r.int32()
	if err != nil || v < 0 {
		return 0, errMalformed
	}
	return v, nil
}

func (r *reader) int32() (int32, error) {
	c, err := r.next(0x02)
	b := c.bytes()
	if err != nil || len(b) == 0 || len(b) > 4 {
		return 0, errMalformed
	}
	v := int32(int8(b[0])) //nolint:gosec // the sign of the number is that of its first octet
	for _, x := range b[1:] {
		v = v<<8 | int32(x)
	}
	return v, nil
}

// octets reads an OCTET STRING of lo to hi octets.
func (r *reader) octets(lo, hi int) ([]byte, error) {
	c, err := r.next(0x04)
	if err != nil || c.end-c.pos < lo || c.end-c.pos > hi {
		return nil, errMalformed
	}
	return c.bytes(), nil
}

// Name is an OBJECT IDENTIFIER as its numbers.
type Name []uint32

func (r *reader) name() (Name, error) {
	c, err := r.next(0x06)
	b := c.bytes()
	if err != nil || len(b) == 0 || b[len(b)-1]&0x80 != 0 {
		return nil, errMalformed
	}
	out := make(Name, 0, 16)
	var v uint64
	start := true
	for _, x := range b {
		if start && x == 0x80 { // a number with leading zeros
			return nil, errMalformed
		}
		start = false
		if v = v<<7 | uint64(x&0x7f); v > 1<<32-1 {
			return nil, errMalformed
		}
		if x&0x80 != 0 {
			continue
		}
		start = true
		if len(out) == 0 {
			first := min(v/40, 2)
			out = append(out, uint32(first), uint32(v-first*40)) //nolint:gosec // below 2^32
		} else {
			out = append(out, uint32(v)) //nolint:gosec // below 2^32
		}
		if len(out) > maxSubIDs {
			return nil, errMalformed
		}
		v = 0
	}
	return out, nil
}

// message is the outside of a message: all that can be read of it before anything is checked.
type message struct {
	id         int32
	maxSize    int
	flags      byte
	engineID   []byte
	boots      int32
	time       int32
	user       []byte
	auth       reader // where the authentication parameter is
	priv       []byte
	data       reader // the rest: the scoped PDU, or an octet string of it encrypted
	model      int32
	badVersion bool
}

const (
	flagAuth       = 0x01
	flagPriv       = 0x02
	flagReportable = 0x04
)

func readMessage(b []byte) (message, error) {
	var m message
	if len(b) > maxRequest {
		return m, errMalformed
	}
	all := reader{b: b, end: len(b)}
	body, err := all.next(0x30)
	if err != nil || !all.done() {
		return m, errMalformed
	}
	v, err := body.int32()
	if err != nil {
		return m, err
	}
	if v != 3 {
		m.badVersion = true
		return m, errMalformed
	}
	g, err := body.next(0x30)
	if err != nil {
		return m, err
	}
	if m.id, err = g.int31(); err != nil {
		return m, err
	}
	size, err := g.int31()
	if err != nil || size < minMaxSize {
		return m, errMalformed
	}
	m.maxSize = int(size)
	fl, err := g.octets(1, 1)
	if err != nil {
		return m, err
	}
	if m.flags = fl[0]; m.flags&^(flagAuth|flagPriv|flagReportable) != 0 || m.flags&(flagAuth|flagPriv) == flagPriv {
		return m, errMalformed
	}
	if m.model, err = g.int31(); err != nil || !g.done() || m.model != 3 {
		return m, errMalformed
	}
	sec, err := body.next(0x04)
	if err != nil {
		return m, err
	}
	usm, err := sec.next(0x30)
	if err != nil || !sec.done() {
		return m, errMalformed
	}
	if m.engineID, err = usm.octets(0, 32); err != nil {
		return m, err
	}
	if m.boots, err = usm.int31(); err != nil {
		return m, err
	}
	if m.time, err = usm.int31(); err != nil {
		return m, err
	}
	if m.user, err = usm.octets(0, 32); err != nil {
		return m, err
	}
	if m.auth, err = usm.next(0x04); err != nil {
		return m, err
	}
	if m.priv, err = usm.octets(0, 32); err != nil || !usm.done() {
		return m, errMalformed
	}
	want := byte(0x30)
	if m.flags&flagPriv != 0 {
		want = 0x04
	}
	if body.tag() != want {
		return m, errMalformed
	}
	m.data = body
	return m, nil
}

// request is a scoped PDU. a and b are the error status and index, or the non-repeaters and the repetitions of a GetBulk.
type request struct {
	engine, context []byte
	tag             byte
	id              int32
	a, b            int32
	names           []Name
	binds           []byte // as they came: an answer that refuses the request gives them back
}

func readScoped(r *reader) (request, error) {
	var q request
	s, err := r.next(0x30)
	if err != nil || !r.done() {
		return q, errMalformed
	}
	if q.engine, err = s.octets(0, 32); err != nil {
		return q, err
	}
	if q.context, err = s.octets(0, 255); err != nil {
		return q, err
	}
	q.tag = s.tag()
	if q.tag&0xe0 != 0xa0 {
		return q, errMalformed
	}
	p, err := s.next(q.tag)
	if err != nil || !s.done() {
		return q, errMalformed
	}
	if q.id, err = p.int32(); err != nil {
		return q, err
	}
	if q.a, err = p.int32(); err != nil {
		return q, err
	}
	if q.b, err = p.int32(); err != nil {
		return q, err
	}
	l, err := p.next(0x30)
	if err != nil || !p.done() {
		return q, errMalformed
	}
	q.binds = l.bytes()
	for !l.done() {
		vb, err := l.next(0x30)
		if err != nil || len(q.names) == maxBinds {
			return q, errMalformed
		}
		n, err := vb.name()
		if err != nil {
			return q, err
		}
		if _, err := vb.next(vb.tag()); err != nil || !vb.done() {
			return q, errMalformed
		}
		q.names = append(q.names, n)
	}
	return q, nil
}
