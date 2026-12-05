// SPDX-License-Identifier: AGPL-3.0-only

package ha

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"syscall"
	"time"
)

// echoPayload is the start of the data of an echo request: what it is for, if anyone looks. A random nonce follows it, and an answer must carry both back.
var echoPayload = []byte("osbc-ha: gateway probe")

const nonceSize = 16

// probeAttempts is how many echo requests a probe sends, one after the other, before it says the gateway does not answer: a single lost packet is not a lost gateway.
const probeAttempts = 3

// icmpConn is the raw ICMP socket of a probe (a net.PacketConn is one).
type icmpConn interface {
	WriteTo(b []byte, addr net.Addr) (int, error)
	ReadFrom(b []byte) (int, net.Addr, error)
	SetReadDeadline(t time.Time) error
	Close() error
}

// ICMPGateway answers whether this node reaches its upstream gateway: an ICMP echo request to the gateway's address, answered by that address. It needs
// CAP_NET_RAW. An answer counts only when it comes from the gateway's address, is an echo reply and carries the identifier of this probe and a sequence number it
// sent: what else the socket sees (the replies of other programs' pings, errors, requests) is ignored.
type ICMPGateway struct {
	Addr    netip.Addr
	Timeout time.Duration // for all the attempts (900 ms by default)
	// Listen opens the socket (a raw ICMP socket by default); tests give it a fake.
	Listen func(v6 bool) (icmpConn, error)
}

// icmpChecksum is the Internet checksum of an ICMPv4 message, with the checksum field as it is: the sum of a message with a good checksum is 0xffff, and the
// checksum to put in is that of the message with the field zeroed.
func icmpChecksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum) //nolint:gosec // folded to 16 bits
}

func echoRequest(v6 bool, id, seq uint16, nonce []byte) []byte {
	b := make([]byte, 8, 8+len(echoPayload)+len(nonce))
	b[0] = 8
	if v6 {
		b[0] = 128
	}
	binary.BigEndian.PutUint16(b[4:], id)
	binary.BigEndian.PutUint16(b[6:], seq)
	b = append(b, echoPayload...)
	b = append(b, nonce...)
	if !v6 { // the kernel fills in the checksum of an ICMPv6 message on a raw socket
		binary.BigEndian.PutUint16(b[2:], icmpChecksum(b))
	}
	return b
}

// isEchoReply says whether pkt (an ICMP message: Go's raw socket has taken the IP header off) is an echo reply with this identifier, one of the sequence numbers 1
// to lastSeq and the data of the request (the payload and the nonce): the identifier is 16 bits, the nonce is not guessable. The checksum of an IPv4 message is
// checked too (the kernel checks that of ICMPv6, but not that of ICMPv4 on a raw socket).
func isEchoReply(pkt []byte, v6 bool, id, lastSeq uint16, nonce []byte) bool {
	if len(pkt) != 8+len(echoPayload)+len(nonce) {
		return false
	}
	want := byte(0)
	if v6 {
		want = 129
	} else if icmpChecksum(pkt) != 0 {
		return false
	}
	seq := binary.BigEndian.Uint16(pkt[6:])
	return pkt[0] == want && pkt[1] == 0 && binary.BigEndian.Uint16(pkt[4:]) == id && seq >= 1 && seq <= lastSeq &&
		string(pkt[8:8+len(echoPayload)]) == string(echoPayload) && subtle.ConstantTimeCompare(pkt[8+len(echoPayload):], nonce) == 1
}

// firstHopOnly limits the packets of the socket to the first hop (the gateway is on the link of the node): a probe that the routing would carry elsewhere, because
// the interface or its route went and a default route on another link is left, dies at the first router, which cannot then answer for the gateway.
func firstHopOnly(v6 bool) func(network, address string, c syscall.RawConn) error {
	return func(_, _ string, c syscall.RawConn) error {
		var serr error
		if err := c.Control(func(fd uintptr) {
			if v6 {
				serr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, syscall.IPV6_UNICAST_HOPS, 1) //nolint:gosec // a file descriptor
			} else {
				serr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_TTL, 1) //nolint:gosec // a file descriptor
			}
		}); err != nil {
			return err
		}
		return serr
	}
}

func listenRaw(v6 bool) (icmpConn, error) {
	lc := net.ListenConfig{Control: firstHopOnly(v6)}
	if v6 {
		return lc.ListenPacket(context.Background(), "ip6:ipv6-icmp", "::")
	}
	return lc.ListenPacket(context.Background(), "ip4:icmp", "0.0.0.0")
}

// Reachable sends the echo requests and waits for the answer; anything that goes wrong is "not reachable".
func (g *ICMPGateway) Reachable(ctx context.Context) bool {
	a := g.Addr
	if !a.IsValid() || a.Zone() != "" || a.IsUnspecified() || a.IsLoopback() || a.IsMulticast() || a.IsLinkLocalUnicast() || a.Is4In6() || ctx.Err() != nil {
		return false
	}
	listen := g.Listen
	if listen == nil {
		listen = listenRaw
	}
	v6 := a.Is6()
	conn, err := listen(v6)
	if err != nil {
		return false
	}
	defer func() { _ = conn.Close() }()
	var idb [2]byte
	if _, err := rand.Read(idb[:]); err != nil {
		return false
	}
	id := binary.BigEndian.Uint16(idb[:])
	nonce := make([]byte, nonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return false
	}
	total := g.Timeout
	if total < 30*time.Millisecond { // too little to wait for anything: the default
		total = 900 * time.Millisecond
	}
	slot := total / probeAttempts
	to := &net.IPAddr{IP: net.IP(a.AsSlice())}
	buf := make([]byte, 1500)
	for seq := uint16(1); seq <= probeAttempts; seq++ {
		if ctx.Err() != nil {
			return false
		}
		if _, err := conn.WriteTo(echoRequest(v6, id, seq, nonce), to); err != nil {
			continue
		}
		end := time.Now().Add(slot)
		for time.Now().Before(end) {
			if ctx.Err() != nil {
				return false
			}
			step := time.Now().Add(50 * time.Millisecond)
			if step.After(end) {
				step = end
			}
			_ = conn.SetReadDeadline(step)
			n, from, err := conn.ReadFrom(buf)
			if err != nil {
				var ne net.Error
				if errors.As(err, &ne) && ne.Timeout() {
					continue
				}
				break // an error that is not the end of the read time is not read again at once
			}
			src, ok := from.(*net.IPAddr)
			if !ok {
				continue
			}
			if s, ok := netip.AddrFromSlice(src.IP); !ok || s.Unmap() != a {
				continue
			}
			if isEchoReply(buf[:n], v6, id, probeAttempts, nonce) {
				return true
			}
		}
	}
	return false
}
