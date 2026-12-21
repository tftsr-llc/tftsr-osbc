// SPDX-License-Identifier: AGPL-3.0-only

package sso

import (
	"context"
	"crypto/tls"
	"net"
	"strings"
	"sync"
	"testing"
)

// fakeLDAP is a small LDAP server: simple bind, StartTLS, and a search that evaluates the filter it is sent. It behaves like the servers that
// make the classic mistakes (a bind with a name and an empty password succeeds).
type fakeLDAP struct {
	ln       net.Listener
	tlsCfg   *tls.Config
	implicit bool // LDAPS: TLS from the first byte
	svcDN    string
	svcPW    string
	entries  []*fakeEntry
	bigEntry int // when set, a search reply is a message this big

	mu       sync.Mutex
	binds    []string // "dn|password" of every bind the server saw
	filters  []string // the search filters, as the server decoded them
	searches int
}

type fakeEntry struct {
	dn    string
	attrs map[string][]string // lower-case names
	pw    string
}

func (f *fakeEntry) get(a string) []string { return f.attrs[strings.ToLower(a)] }

func startFakeLDAP(t *testing.T, cfg *tls.Config, implicit bool) *fakeLDAP {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeLDAP{ln: ln, tlsCfg: cfg, implicit: implicit}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go f.serve(c)
		}
	}()
	return f
}

func (f *fakeLDAP) addr() string { return f.ln.Addr().String() }

func (f *fakeLDAP) seenBinds() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.binds...)
}

func (f *fakeLDAP) seenFilters() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.filters...)
}

func result(msgID int, op byte, code int) []byte {
	return tlv(tagSequence, cat(berInt(tagInteger, msgID), tlv(op, cat(berInt(tagEnumerated, code), berStr(""), berStr("")))))
}

func (f *fakeLDAP) serve(raw net.Conn) {
	defer func() { _ = raw.Close() }()
	c := raw
	if f.implicit {
		tc := tls.Server(raw, f.tlsCfg)
		if tc.HandshakeContext(context.Background()) != nil {
			return
		}
		c = tc
	}
	for {
		msg, err := readMessage(c, 1<<20)
		if err != nil {
			return
		}
		idb, rest, err := expect(msg, tagInteger)
		if err != nil {
			return
		}
		id, _ := decodeInt(idb)
		op, body, _, err := readTLV(rest)
		if err != nil {
			return
		}
		switch op {
		case 0x42:
			return
		case 0x77: // StartTLS
			if f.tlsCfg == nil || f.implicit {
				_, _ = c.Write(result(id, 0x78, 2))
				continue
			}
			_, _ = c.Write(result(id, 0x78, 0))
			tc := tls.Server(c, f.tlsCfg)
			if tc.HandshakeContext(context.Background()) != nil {
				return
			}
			c = tc
		case 0x60:
			_, r, _ := expect(body, tagInteger)
			dn, r, _ := expect(r, tagOctetString)
			pw, _, _ := expect(r, 0x80)
			f.mu.Lock()
			f.binds = append(f.binds, string(dn)+"|"+string(pw))
			f.mu.Unlock()
			_, _ = c.Write(result(id, 0x61, f.checkBind(string(dn), string(pw))))
		case 0x63:
			f.search(c, id, body)
		default:
			return
		}
	}
}

func (f *fakeLDAP) checkBind(dn, pw string) int {
	if dn == f.svcDN && f.svcDN != "" {
		if pw == f.svcPW {
			return 0
		}
		return 49
	}
	if pw == "" {
		return 0 // the classic mistake: a name and no password is an unauthenticated bind, which many servers accept
	}
	for _, e := range f.entries {
		if strings.EqualFold(e.dn, dn) && e.pw == pw {
			return 0
		}
	}
	return 49
}

func (f *fakeLDAP) search(c net.Conn, id int, body []byte) {
	base, r, _ := expect(body, tagOctetString)
	_, r, _ = expect(r, tagEnumerated)
	_, r, _ = expect(r, tagEnumerated)
	sl, r, _ := expect(r, tagInteger)
	sizeLimit, _ := decodeInt(sl)
	_, r, _ = expect(r, tagInteger)
	_, r, _ = expect(r, tagBoolean)
	ft, fb, r, _ := readTLV(r)
	filter, err := decodeFilterForTest(ft, fb)
	f.mu.Lock()
	f.searches++
	f.filters = append(f.filters, filterText(filter))
	f.mu.Unlock()
	if err != nil || filter == nil {
		_, _ = c.Write(result(id, 0x65, 2))
		return
	}
	attrsRaw, _, _ := expect(r, tagSequence)
	var want []string
	for len(attrsRaw) > 0 {
		var a []byte
		a, attrsRaw, _ = expect(attrsRaw, tagOctetString)
		want = append(want, string(a))
	}
	if f.bigEntry > 0 {
		big := strings.Repeat("A", f.bigEntry)
		_, _ = c.Write(tlv(tagSequence, cat(berInt(tagInteger, id), tlv(0x64, cat(berStr(big), tlv(tagSequence, nil))))))
		return
	}
	n := 0
	for _, e := range f.entries {
		if !strings.HasSuffix(strings.ToLower(e.dn), strings.ToLower(string(base))) || !evalFilter(filter, e) {
			continue
		}
		if sizeLimit > 0 && n >= sizeLimit {
			_, _ = c.Write(result(id, 0x65, 4))
			return
		}
		n++
		var attrs []byte
		for _, a := range want {
			vs := e.get(a)
			if len(vs) == 0 {
				continue
			}
			var vals []byte
			for _, v := range vs {
				vals = append(vals, berStr(v)...)
			}
			attrs = append(attrs, tlv(tagSequence, cat(berStr(a), tlv(tagSet, vals)))...)
		}
		_, _ = c.Write(tlv(tagSequence, cat(berInt(tagInteger, id), tlv(0x64, cat(berStr(e.dn), tlv(tagSequence, attrs))))))
	}
	_, _ = c.Write(result(id, 0x65, 0))
}

// decodeFilterForTest reads the BER form of a filter back into a tree: the server's own reading, independent of how the client wrote it.
func decodeFilterForTest(tag byte, body []byte) (*filterNode, error) {
	switch tag {
	case 0xa0, 0xa1, 0xa2:
		n := &filterNode{kind: map[byte]filterKind{0xa0: fAnd, 0xa1: fOr, 0xa2: fNot}[tag]}
		for len(body) > 0 {
			t, c, rest, err := readTLV(body)
			if err != nil {
				return nil, err
			}
			k, err := decodeFilterForTest(t, c)
			if err != nil {
				return nil, err
			}
			n.kids = append(n.kids, k)
			body = rest
		}
		return n, nil
	case 0xa3, 0xa5, 0xa6, 0xa8:
		a, r, err := expect(body, tagOctetString)
		if err != nil {
			return nil, err
		}
		v, _, err := expect(r, tagOctetString)
		if err != nil {
			return nil, err
		}
		kind := map[byte]filterKind{0xa3: fEqual, 0xa5: fGE, 0xa6: fLE, 0xa8: fApprox}[tag]
		return &filterNode{kind: kind, attr: string(a), value: string(v)}, nil
	case 0x87:
		return &filterNode{kind: fPresent, attr: string(body)}, nil
	}
	return nil, errBER
}

func filterText(n *filterNode) string {
	if n == nil {
		return "<nil>"
	}
	switch n.kind {
	case fAnd, fOr, fNot:
		op := map[filterKind]string{fAnd: "&", fOr: "|", fNot: "!"}[n.kind]
		s := "(" + op
		for _, k := range n.kids {
			s += filterText(k)
		}
		return s + ")"
	case fPresent:
		return "(" + n.attr + "=*)"
	}
	return "(" + n.attr + "=" + escapeFilter(n.value) + ")"
}

func evalFilter(n *filterNode, e *fakeEntry) bool {
	switch n.kind {
	case fAnd:
		for _, k := range n.kids {
			if !evalFilter(k, e) {
				return false
			}
		}
		return true
	case fOr:
		for _, k := range n.kids {
			if evalFilter(k, e) {
				return true
			}
		}
		return false
	case fNot:
		return !evalFilter(n.kids[0], e)
	case fPresent:
		return len(e.get(n.attr)) > 0
	case fEqual:
		if strings.EqualFold(n.attr, "dn") {
			return strings.EqualFold(e.dn, n.value)
		}
		for _, v := range e.get(n.attr) {
			if strings.EqualFold(v, n.value) {
				return true
			}
		}
	}
	return false
}
