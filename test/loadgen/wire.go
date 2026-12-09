// SPDX-License-Identifier: AGPL-3.0-only

package main

// The IPv4 and UDP headers of the batched audio path, which goes past the kernel's UDP on both sides.

import (
	"encoding/binary"
	"net/netip"
)

const (
	ipHeader    = 20
	ipUDPHeader = ipHeader + 8
	protocolUDP = 17
)

// udpSum is the ones' complement sum of RFC 768 over the pseudo header and the datagram, folded to 16 bits.
func udpSum(addresses, udp []byte) uint16 {
	sum := uint64(protocolUDP) + uint64(len(udp))
	sum += uint64(binary.BigEndian.Uint32(addresses)) + uint64(binary.BigEndian.Uint32(addresses[4:]))
	for len(udp) >= 8 {
		v := binary.BigEndian.Uint64(udp)
		sum += v>>32 + v&0xffffffff
		udp = udp[8:]
	}
	if len(udp) >= 4 {
		sum += uint64(binary.BigEndian.Uint32(udp))
		udp = udp[4:]
	}
	if len(udp) >= 2 {
		sum += uint64(binary.BigEndian.Uint16(udp))
		udp = udp[2:]
	}
	if len(udp) == 1 {
		sum += uint64(udp[0]) << 8
	}
	for sum > 0xffff {
		sum = sum>>16 + sum&0xffff
	}
	return uint16(sum)
}

// writeUDP4 puts the headers in front of the n bytes at p[ipUDPHeader:] and returns the length of the datagram. Both
// addresses are IPv4. The IP checksum is left to the kernel (a raw socket fills it in).
func writeUDP4(p []byte, src, dst netip.AddrPort, n int) int {
	total := ipUDPHeader + n
	p = p[:total]
	p[0], p[1] = 0x45, 0
	binary.BigEndian.PutUint16(p[2:], uint16(total)) //nolint:gosec // an audio packet
	binary.BigEndian.PutUint32(p[4:], 0x00004000)    // no identification, don't fragment
	p[8], p[9], p[10], p[11] = 64, protocolUDP, 0, 0
	a, b := src.Addr().As4(), dst.Addr().As4()
	copy(p[12:], a[:])
	copy(p[16:], b[:])
	udp := p[ipHeader:]
	binary.BigEndian.PutUint16(udp, src.Port())
	binary.BigEndian.PutUint16(udp[2:], dst.Port())
	binary.BigEndian.PutUint16(udp[4:], uint16(8+n)) //nolint:gosec // an audio packet
	udp[6], udp[7] = 0, 0
	sum := ^udpSum(p[12:ipHeader], udp)
	if sum == 0 { // 0 says there is none
		sum = 0xffff
	}
	binary.BigEndian.PutUint16(udp[6:], sum)
	return total
}

// readUDP4 takes an IPv4 datagram apart. With verify, one whose UDP checksum is wrong is refused, as the kernel's UDP
// would; without, the checksum is one the sender's side has yet to fill in (local and virtual links).
func readUDP4(p []byte, verify bool) (src netip.AddrPort, dstPort uint16, payload []byte, ok bool) {
	if len(p) < ipUDPHeader || p[0]>>4 != 4 || p[9] != protocolUDP || binary.BigEndian.Uint16(p[6:])&0x3fff != 0 {
		return src, 0, nil, false
	}
	header, total := 4*int(p[0]&0x0f), int(binary.BigEndian.Uint16(p[2:]))
	if header < ipHeader || total > len(p) || total < header+8 {
		return src, 0, nil, false
	}
	udp := p[header:total]
	n := int(binary.BigEndian.Uint16(udp[4:]))
	if n < 8 || n > len(udp) {
		return src, 0, nil, false
	}
	udp = udp[:n]
	// a correct datagram sums, checksum included, to all ones
	if verify && (udp[6] != 0 || udp[7] != 0) && udpSum(p[12:ipHeader], udp) != 0xffff {
		return src, 0, nil, false
	}
	src = netip.AddrPortFrom(netip.AddrFrom4([4]byte(p[12:16])), binary.BigEndian.Uint16(udp))
	return src, binary.BigEndian.Uint16(udp[2:]), udp[8:], true
}
