// SPDX-License-Identifier: AGPL-3.0-only

package ha

import (
	"errors"
	"net"
	"net/netip"
)

// ARPFrame is an Ethernet frame with a gratuitous ARP for an IPv4 address: the sender and the target are both the address, sent to everyone. A request
// (reply false) updates the caches that have the address; a reply updates them too, on the systems that only take a reply.
func ARPFrame(mac net.HardwareAddr, ip netip.Addr, reply bool) ([]byte, error) {
	if len(mac) != 6 {
		return nil, errors.New("ha: a hardware address of six bytes is needed")
	}
	if !ip.Is4() {
		return nil, errors.New("ha: ARP is for IPv4 addresses")
	}
	b := make([]byte, 0, 42)
	b = append(b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff)
	b = append(b, mac...)
	b = append(b, 0x08, 0x06, 0x00, 0x01, 0x08, 0x00, 0x06, 0x04, 0x00, 0x01)
	if reply {
		b[21] = 2
	}
	a := ip.As4()
	b = append(b, mac...)
	b = append(b, a[:]...)
	if reply {
		b = append(b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff)
	} else {
		b = append(b, 0, 0, 0, 0, 0, 0)
	}
	b = append(b, a[:]...)
	return b, nil
}

// NAPacket is the ICMPv6 message of an unsolicited neighbour advertisement for an IPv6 address (the override flag, the hardware address as an option), with the
// checksum for the address as the source and all nodes (ff02::1) as the destination. It must be sent with a hop limit of 255.
func NAPacket(mac net.HardwareAddr, ip netip.Addr) ([]byte, error) {
	if len(mac) != 6 {
		return nil, errors.New("ha: a hardware address of six bytes is needed")
	}
	if !ip.Is6() || ip.Is4In6() {
		return nil, errors.New("ha: a neighbour advertisement is for IPv6 addresses")
	}
	p := make([]byte, 32)
	p[0] = 136
	p[4] = 0x20
	copy(p[8:24], ip.AsSlice())
	p[24], p[25] = 2, 1
	copy(p[26:32], mac)
	c := icmp6Checksum(ip, netip.MustParseAddr("ff02::1"), p)
	p[2], p[3] = byte(c>>8), byte(c&0xff)
	return p, nil
}

// icmp6Checksum is the checksum of an ICMPv6 message over the pseudo header (RFC 8200 section 8.1); with the checksum field filled in, the result is 0.
func icmp6Checksum(src, dst netip.Addr, msg []byte) uint16 {
	var sum uint32
	add := func(b []byte) {
		for i := 0; i+1 < len(b); i += 2 {
			sum += uint32(b[i])<<8 | uint32(b[i+1])
		}
		if len(b)%2 == 1 {
			sum += uint32(b[len(b)-1]) << 8
		}
	}
	s, d := src.As16(), dst.As16()
	add(s[:])
	add(d[:])
	sum += uint32(len(msg)) //nolint:gosec // a message of a few bytes
	sum += 58
	add(msg)
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum) //nolint:gosec // the sum is folded to 16 bits
}
