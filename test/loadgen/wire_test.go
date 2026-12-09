// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"
)

// slowChecksum is RFC 768 the obvious way, to check the quick one against.
func slowChecksum(p []byte) uint16 {
	var sum uint32
	add := func(b []byte) {
		for i := 0; i < len(b); i += 2 {
			v := uint32(b[i]) << 8
			if i+1 < len(b) {
				v |= uint32(b[i+1])
			}
			sum += v
		}
	}
	add(p[12:20])
	sum += 17 + uint32(len(p)-20) //nolint:gosec // a datagram
	add(p[20:26])
	add(p[28:])
	for sum > 0xffff {
		sum = sum>>16 + sum&0xffff
	}
	if sum == 0xffff {
		return 0xffff
	}
	return ^uint16(sum)
}

func TestDatagramHeaders(t *testing.T) {
	src, dst := netip.MustParseAddrPort("192.0.2.20:40000"), netip.MustParseAddrPort("198.51.100.7:16384")
	for _, n := range []int{0, 1, 2, 3, 5, 160, 172, 176, 182} {
		p := make([]byte, ipUDPHeader+n)
		for i := range n {
			p[ipUDPHeader+i] = byte(i*37 + 11) //nolint:gosec // any bytes
		}
		if got := writeUDP4(p, src, dst, n); got != len(p) {
			t.Fatalf("length %d", got)
		}
		if p[0] != 0x45 || p[9] != 17 || p[8] != 64 || int(binary.BigEndian.Uint16(p[2:])) != len(p) || binary.BigEndian.Uint16(p[6:]) != 0x4000 {
			t.Fatalf("IP header % x", p[:20])
		}
		if int(binary.BigEndian.Uint16(p[24:])) != n+8 || binary.BigEndian.Uint16(p[26:]) != slowChecksum(p) {
			t.Fatalf("n=%d UDP header % x, want checksum %04x", n, p[20:28], slowChecksum(p))
		}
		from, port, payload, ok := readUDP4(p, true)
		if !ok || from != src || port != dst.Port() || !bytes.Equal(payload, p[ipUDPHeader:]) {
			t.Fatalf("n=%d read back %v %d %v", n, from, port, ok)
		}
		// padding of a short Ethernet frame is not part of the datagram
		if _, _, payload, ok := readUDP4(append(bytes.Clone(p), 0, 0, 0), true); !ok || len(payload) != n {
			t.Fatalf("n=%d with padding: %d %v", n, len(payload), ok)
		}
	}
}

// A datagram the kernel's UDP would have thrown away must not count as audio received.
func TestBadDatagramsAreNotRead(t *testing.T) {
	src, dst := netip.MustParseAddrPort("192.0.2.20:40000"), netip.MustParseAddrPort("198.51.100.7:16384")
	good := make([]byte, ipUDPHeader+172)
	writeUDP4(good, src, dst, 172)
	for name, spoil := range map[string]func([]byte) []byte{
		"corrupt payload": func(p []byte) []byte { p[100] ^= 4; return p },
		"corrupt address": func(p []byte) []byte { p[15] ^= 1; return p },
		"not UDP":         func(p []byte) []byte { p[9] = 6; return p },
		"not IPv4":        func(p []byte) []byte { p[0] = 0x65; return p },
		"short IHL":       func(p []byte) []byte { p[0] = 0x44; return p },
		"fragment":        func(p []byte) []byte { p[6] = 0x20; return p },
		"cut short":       func(p []byte) []byte { return p[:100] },
		"no UDP header":   func(p []byte) []byte { return p[:24] },
		"UDP length long": func(p []byte) []byte { p[24], p[25] = 1, 0; return p },
		"UDP length tiny": func(p []byte) []byte { p[24], p[25] = 0, 7; return p },
		"IHL beyond":      func(p []byte) []byte { p[0] = 0x4f; return p[:40] },
		"nothing":         func(p []byte) []byte { return p[:0] },
	} {
		if _, _, _, ok := readUDP4(spoil(bytes.Clone(good)), true); ok {
			t.Errorf("%s accepted", name)
		}
	}
	// the checksum is not checked where the kernel says it is not filled in yet, and 0 means there is none
	p := bytes.Clone(good)
	p[100] ^= 4
	if _, _, _, ok := readUDP4(p, false); !ok {
		t.Error("unverified datagram refused")
	}
	p[26], p[27] = 0, 0
	if _, _, _, ok := readUDP4(p, true); !ok {
		t.Error("datagram without checksum refused")
	}
}
