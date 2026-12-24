// SPDX-License-Identifier: AGPL-3.0-only

package nettool

import (
	"encoding/binary"
	"net/netip"
	"slices"
)

// The filter runs in the kernel: with a host or a port, the other calls cost next to nothing, and of a packet that is on no SIP port only the headers ever reach this program.
// What it lets through is looked at again (tool.wanted), so it may let through too much and never too little.

// instr is one instruction of the classic BPF.
type instr struct {
	code   uint16
	jt, jf uint8
	k      uint32
}

const (
	ldW     = 0x20 // A = 4 bytes at k
	ldH     = 0x28
	ldB     = 0x30
	ldHX    = 0x48 // A = 2 bytes at X+k
	ldxIHL  = 0xb1 // X = the length of the IPv4 header at k
	jumpTo  = 0x05
	jumpEq  = 0x15
	jumpSet = 0x45
	give    = 0x06 // the packet, k bytes of it at most

	whole    = 65535
	maxPorts = 256
	headers  = 192 // more than Ethernet with a tag, IP with its options and TCP with its options
)

// filterMaker writes a program whose jumps go to labels. A label is far away: only the unconditional jump has the room for it.
type filterMaker struct {
	prog   []instr
	labels map[string]uint32
	jumps  map[int]string
}

func (m *filterMaker) do(code uint16, k uint32) { m.prog = append(m.prog, instr{code: code, k: k}) }
func (m *filterMaker) label(l string)           { m.labels[l] = uint32(len(m.prog)) } //nolint:gosec // short
func (m *filterMaker) to(l string) {
	m.jumps[len(m.prog)] = l
	m.do(jumpTo, 0)
}

// when goes to a label when the test is true.
func (m *filterMaker) when(test uint16, k uint32, l string) {
	m.prog = append(m.prog, instr{test, 0, 1, k})
	m.to(l)
}

func (t *tool) filter() []instr {
	m := &filterMaker{labels: map[string]uint32{}, jumps: map[int]string{}}
	host, herr := netip.ParseAddr(t.Host)
	protos := map[string][2]uint32{"udp": {udpProto, udpProto}, "tcp": {tcpProto, tcpProto}, "icmp": {icmpProto, icmp6}}[t.Protocol]
	sip := append([]int{5060, 5061}, t.SIPPorts...)
	slices.Sort(sip)
	sip = slices.Compact(sip)

	m.do(ldH, 12)
	m.when(jumpEq, 0x0800, "ip4")
	m.when(jumpEq, 0x86dd, "ip6")
	m.when(jumpEq, 0x8100, "all") // a tag that the card did not take off
	m.when(jumpEq, 0x88a8, "all")
	m.to("no")

	m.label("ip4")
	if herr == nil {
		if !host.Is4() {
			m.to("no")
		}
		a := host.As16()
		k := binary.BigEndian.Uint32(a[12:])
		m.do(ldW, 14+12)
		m.when(jumpEq, k, "host4")
		m.do(ldW, 14+16)
		m.when(jumpEq, k, "host4")
		m.to("no")
	}
	m.label("host4")
	m.do(ldB, 14+9)
	if t.Protocol != "" {
		m.when(jumpEq, protos[0], "proto4")
		m.when(jumpEq, protos[1], "proto4")
		m.to("no")
	}
	m.label("proto4")
	if t.Port != 0 { // the errors of a port come as ICMP
		m.when(jumpEq, icmpProto, "headers")
	}
	m.when(jumpEq, udpProto, "ports4")
	m.when(jumpEq, tcpProto, "ports4")
	m.to("noports")
	m.label("ports4")
	m.do(ldH, 14+6)
	m.when(jumpSet, 0x1fff, "noports") // a later fragment
	m.do(ldxIHL, 14)
	m.do(ldHX, 14)
	m.port(t.Port, sip)
	m.do(ldHX, 16)
	m.port(t.Port, sip)
	m.to("noports")

	m.label("ip6")
	if herr == nil {
		if host.Is4() {
			m.to("no")
		}
		a := host.As16()
		for i, at := range []uint32{14 + 8, 14 + 24} {
			next := []string{"dst6", "no"}[i]
			for w := range uint32(4) {
				m.do(ldW, at+4*w)
				m.prog = append(m.prog, instr{jumpEq, 1, 0, binary.BigEndian.Uint32(a[4*w:])})
				m.to(next)
			}
			m.to("host6")
			if i == 0 {
				m.label("dst6")
			}
		}
	}
	m.label("host6")
	m.do(ldB, 14+6)
	m.when(jumpEq, 44, "all") // a fragment
	if t.Protocol != "" {
		m.when(jumpEq, protos[0], "proto6")
		m.when(jumpEq, protos[1], "proto6")
		m.to("no")
	}
	m.label("proto6")
	if t.Port != 0 {
		m.when(jumpEq, icmp6, "headers")
	}
	m.when(jumpEq, udpProto, "ports6")
	m.when(jumpEq, tcpProto, "ports6")
	m.to("noports")
	m.label("ports6")
	m.do(ldH, 14+40)
	m.port(t.Port, sip)
	m.do(ldH, 14+42)
	m.port(t.Port, sip)

	m.label("noports") // or none that is one for SIP, or that was asked for
	if t.Port != 0 {
		m.to("no")
	}
	m.label("headers")
	m.do(give, headers)
	m.label("all")
	m.do(give, whole)
	m.label("no")
	m.do(give, 0)
	for i, l := range m.jumps {
		m.prog[i].k = m.labels[l] - uint32(i) - 1 //nolint:gosec // short
	}
	return m.prog
}

// port looks at the port in A. With no port asked for, only what is on a port for SIP is wanted whole; with one, a packet that has it is wanted, whole as both of its ports are not
// known here.
func (m *filterMaker) port(port int, sip []int) {
	if port != 0 {
		m.when(jumpEq, uint32(port), "all") //nolint:gosec // a port
		return
	}
	if len(sip) > maxPorts { // the kernel takes 4096 instructions
		m.to("all")
		return
	}
	for _, p := range sip {
		m.when(jumpEq, uint32(p), "all") //nolint:gosec // a port
	}
}
