// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"encoding/binary"
	"testing"
)

func chunk(typ uint16, data []byte) []byte {
	b := make([]byte, 6, 6+len(data))
	binary.BigEndian.PutUint16(b[2:], typ)
	binary.BigEndian.PutUint16(b[4:], uint16(6+len(data))) //nolint:gosec // a short test frame
	return append(b, data...)
}

func hep3(chunks ...[]byte) []byte {
	var body []byte
	for _, c := range chunks {
		body = append(body, c...)
	}
	b := append([]byte("HEP3\x00\x00"), body...)
	binary.BigEndian.PutUint16(b[4:], uint16(len(b))) //nolint:gosec // a short test frame
	return b
}

func TestDecodeHEP3(t *testing.T) {
	id := make([]byte, 4)
	binary.BigEndian.PutUint32(id, 2001)
	sec := make([]byte, 4)
	binary.BigEndian.PutUint32(sec, 1700000000)
	b := hep3(chunk(1, []byte{2}), chunk(2, []byte{17}), chunk(3, []byte{10, 0, 0, 1}), chunk(4, []byte{10, 0, 0, 2}), chunk(7, []byte{0x13, 0xc4}), chunk(8, []byte{0x13, 0xc5}),
		chunk(9, sec), chunk(10, make([]byte, 4)), chunk(11, []byte{1}), chunk(12, id), chunk(14, []byte("k")), chunk(15, []byte("INVITE x")), chunk(17, []byte("cid@h")))
	p, n, err := decode(append(b, 0xff))
	if err != nil || n != len(b) {
		t.Fatalf("%v %d", err, n)
	}
	if p.Version != 3 || p.Src != "10.0.0.1" || p.Dst != "10.0.0.2" || p.SrcPort != 5060 || p.DstPort != 5061 || p.CaptureID != 2001 || p.ProtoType != 1 || p.AuthKey != "k" || p.Payload != "INVITE x" || p.Correlation != "cid@h" || p.Time != "2023-11-14T22:13:20Z" {
		t.Errorf("%+v", p)
	}
}

func TestDecodeRefusesATruncatedAndANonHEPPacket(t *testing.T) {
	b := hep3(chunk(15, []byte("x")))
	if _, _, err := decode(b[:len(b)-1]); err == nil {
		t.Error("a truncated packet")
	}
	if _, _, err := decode([]byte("INVITE sip:x SIP/2.0\r\n")); err == nil {
		t.Error("SIP is not HEP")
	}
}

func TestDecodeHEP2(t *testing.T) {
	h := []byte{2, 16, 2, 17, 0x13, 0xc4, 0x13, 0xc5, 10, 0, 0, 1, 10, 0, 0, 2}
	tm := make([]byte, 12)
	binary.LittleEndian.PutUint32(tm, 1700000000)
	binary.LittleEndian.PutUint16(tm[8:], 2001)
	p, _, err := decode(append(append(h, tm...), "INVITE"...))
	if err != nil || p.Version != 2 || p.CaptureID != 2001 || p.Payload != "INVITE" || p.Src != "10.0.0.1" || p.SrcPort != 5060 {
		t.Fatalf("%v %+v", err, p)
	}
}
