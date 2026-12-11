// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"time"
)

// Packet is one decoded HEP packet (version 3, or the older version 2 that carries the same fields in a fixed header).
type Packet struct {
	Transport   string `json:"transport"` // udp, tcp or tls: how it reached the receiver
	Version     int    `json:"version"`
	Family      int    `json:"family"`
	IPProto     int    `json:"ip_proto"`
	Src         string `json:"src"`
	Dst         string `json:"dst"`
	SrcPort     int    `json:"src_port"`
	DstPort     int    `json:"dst_port"`
	Time        string `json:"time"`
	ProtoType   int    `json:"proto_type"` // 1 is SIP, 5 is RTCP
	CaptureID   uint32 `json:"capture_id"`
	AuthKey     string `json:"auth_key,omitempty"`
	Correlation string `json:"correlation_id,omitempty"`
	Payload     string `json:"payload"`
}

var errShort = errors.New("short HEP packet")

// decode reads the first HEP packet of b and returns it with the bytes it used (a stream carries one after another).
func decode(b []byte) (Packet, int, error) {
	if len(b) >= 6 && string(b[:4]) == "HEP3" {
		return decode3(b)
	}
	if len(b) >= 2 && (b[0] == 1 || b[0] == 2) {
		return decode2(b)
	}
	return Packet{}, 0, errors.New("not HEP")
}

func decode3(b []byte) (Packet, int, error) {
	n := int(binary.BigEndian.Uint16(b[4:6]))
	if n < 6 || len(b) < n {
		return Packet{}, 0, errShort
	}
	p := Packet{Version: 3}
	var sec, usec uint32
	for off := 6; off < n; {
		if off+6 > n {
			return Packet{}, 0, errShort
		}
		typ, l := binary.BigEndian.Uint16(b[off+2:]), int(binary.BigEndian.Uint16(b[off+4:]))
		if l < 6 || off+l > n {
			return Packet{}, 0, errShort
		}
		d := b[off+6 : off+l]
		switch {
		case typ == 1 && len(d) == 1:
			p.Family = int(d[0])
		case typ == 2 && len(d) == 1:
			p.IPProto = int(d[0])
		case (typ == 3 || typ == 5) && (len(d) == 4 || len(d) == 16):
			p.Src = net.IP(d).String()
		case (typ == 4 || typ == 6) && (len(d) == 4 || len(d) == 16):
			p.Dst = net.IP(d).String()
		case typ == 7 && len(d) == 2:
			p.SrcPort = int(binary.BigEndian.Uint16(d))
		case typ == 8 && len(d) == 2:
			p.DstPort = int(binary.BigEndian.Uint16(d))
		case typ == 9 && len(d) == 4:
			sec = binary.BigEndian.Uint32(d)
		case typ == 10 && len(d) == 4:
			usec = binary.BigEndian.Uint32(d)
		case typ == 11 && len(d) == 1:
			p.ProtoType = int(d[0])
		case typ == 12 && len(d) == 4:
			p.CaptureID = binary.BigEndian.Uint32(d)
		case typ == 14:
			p.AuthKey = string(d)
		case typ == 15:
			p.Payload = string(d)
		case typ == 17:
			p.Correlation = string(d)
		}
		off += l
	}
	p.Time = time.Unix(int64(sec), int64(usec)*1000).UTC().Format(time.RFC3339Nano)
	return p, n, nil
}

// decode2 reads the fixed header of HEP 2 (a version byte, its own length, the family, the protocol, the ports, the addresses, then the time and the agent id).
func decode2(b []byte) (Packet, int, error) {
	hl := int(b[1])
	if hl != 16 && hl != 40 || len(b) < hl+12 {
		return Packet{}, 0, errShort
	}
	p := Packet{Version: 2, Family: int(b[2]), IPProto: int(b[3]), SrcPort: int(binary.BigEndian.Uint16(b[4:])), DstPort: int(binary.BigEndian.Uint16(b[6:])), ProtoType: 1}
	if p.Family == 2 {
		p.Src, p.Dst = net.IP(b[8:12]).String(), net.IP(b[12:16]).String()
	} else {
		p.Src, p.Dst = net.IP(b[8:24]).String(), net.IP(b[24:40]).String()
	}
	t := b[hl:]
	sec, usec := binary.LittleEndian.Uint32(t), binary.LittleEndian.Uint32(t[4:])
	p.CaptureID = uint32(binary.LittleEndian.Uint16(t[8:]))
	p.Time = time.Unix(int64(sec), int64(usec)*1000).UTC().Format(time.RFC3339Nano)
	p.Payload = string(b[hl+12:])
	return p, len(b), nil
}

func (p Packet) String() string {
	return fmt.Sprintf("v%d %s:%d>%s:%d type %d id %d", p.Version, p.Src, p.SrcPort, p.Dst, p.DstPort, p.ProtoType, p.CaptureID)
}
