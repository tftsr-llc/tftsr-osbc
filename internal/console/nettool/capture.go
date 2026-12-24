// SPDX-License-Identifier: AGPL-3.0-only

package nettool

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/console"
	"github.com/tftsr-llc/tftsr-osbc/internal/trace"
)

// A capture shows who sends what to whom. What the packets carry is left out, because these are 911 calls: no audio, no text, no location, no key. Of a SIP message over UDP
// the headers and the SDP stay, as in the SIP trace (owner, 2026-12-22); of one over TCP the first line is shown, and nothing is saved, because it can be in several packets.

const (
	udpProto  = 17
	tcpProto  = 6
	icmpProto = 1
	icmp6     = 58
)

type packet struct {
	src, dst     netip.Addr
	proto        byte
	sport, dport int
	flags        byte   // of TCP
	l3, l4, data int    // where they start
	end          int    // of the IP packet, as far as it was read
	size         int    // where the IP packet ends on the wire: the kernel gives only the start of what is no signalling
	part         bool   // a later fragment: it has no ports
	frag         bool   // any fragment
	info         string // icmp
}

// parse reads an Ethernet frame. The packet is a stranger's: every length is checked.
func parse(b []byte) (packet, bool) {
	var p packet
	if len(b) < 14 {
		return p, false
	}
	typ, i := binary.BigEndian.Uint16(b[12:]), 14
	for range 2 {
		if (typ == 0x8100 || typ == 0x88a8) && len(b) >= i+4 {
			typ = binary.BigEndian.Uint16(b[i+2:])
			i += 4
		}
	}
	p.l3 = i
	ip := b[i:]
	switch {
	case typ == 0x0800 && len(ip) >= 20 && ip[0]>>4 == 4:
		h, total := int(ip[0]&15)*4, int(binary.BigEndian.Uint16(ip[2:]))
		if h < 20 || total < h || len(ip) < h {
			return p, false
		}
		p.src, p.dst, p.proto = netip.AddrFrom4([4]byte(ip[12:16])), netip.AddrFrom4([4]byte(ip[16:20])), ip[9]
		f := binary.BigEndian.Uint16(ip[6:])
		p.frag, p.part = f&0x3fff != 0, f&0x1fff != 0
		p.l4, p.size, p.end = i+h, i+total, min(len(b), i+total)
	case typ == 0x86dd && len(ip) >= 40 && ip[0]>>4 == 6:
		p.src, p.dst, p.proto = netip.AddrFrom16([16]byte(ip[8:24])), netip.AddrFrom16([16]byte(ip[24:40])), ip[6]
		p.l4, p.size = i+40, i+40+int(binary.BigEndian.Uint16(ip[4:]))
		p.end = min(len(b), p.size)
		if p.proto == 44 { // a fragment
			p.frag = true
			if p.end < p.l4+8 {
				return p, false
			}
			p.part = binary.BigEndian.Uint16(b[p.l4+2:])&0xfff8 != 0
			p.proto = b[p.l4]
			p.l4 += 8
		}
	default:
		return p, false
	}
	p.data = p.l4
	if p.part {
		return p, true
	}
	seg := b[p.l4:max(p.l4, p.end)]
	switch p.proto {
	case udpProto:
		if len(seg) < 8 {
			return p, false
		}
		p.sport, p.dport, p.data = int(binary.BigEndian.Uint16(seg)), int(binary.BigEndian.Uint16(seg[2:])), p.l4+8
	case tcpProto:
		if len(seg) < 20 || int(seg[12]>>4)*4 < 20 || int(seg[12]>>4)*4 > len(seg) {
			return p, false
		}
		p.sport, p.dport, p.flags = int(binary.BigEndian.Uint16(seg)), int(binary.BigEndian.Uint16(seg[2:])), seg[13]
		p.data = p.l4 + int(seg[12]>>4)*4
	case icmpProto, icmp6:
		if len(seg) < 8 {
			return p, false
		}
		p.info = fmt.Sprintf("type %d code %d", seg[0], seg[1])
		p.data = p.l4 + 8
	}
	return p, true
}

func (t *tool) wanted(p packet) bool {
	if t.Host != "" {
		if a, err := netip.ParseAddr(t.Host); err != nil || (p.src != a && p.dst != a) {
			return false
		}
	}
	if t.Port != 0 && p.proto != icmpProto && p.proto != icmp6 && (p.part || (p.sport != t.Port && p.dport != t.Port)) {
		return false
	}
	switch t.Protocol {
	case "udp":
		return p.proto == udpProto
	case "tcp":
		return p.proto == tcpProto
	case "icmp":
		return p.proto == icmpProto || p.proto == icmp6
	}
	return true
}

// signalling says whether the payload is a whole SIP message on a port for SIP. Whatever else is on such a port stays out.
func (t *tool) signalling(p packet, data []byte) bool {
	on := func(port int) bool { return port == 5060 || port == 5061 || slices.Contains(t.SIPPorts, port) }
	if !on(p.sport) && !on(p.dport) || p.frag {
		return false
	}
	l, _, ok := strings.Cut(string(data[:min(len(data), 2048)]), "\r\n")
	return ok && (strings.HasPrefix(l, "SIP/2.0 ") || strings.HasSuffix(l, " SIP/2.0"))
}

// keep is the packet as it is saved: its headers, and of a SIP message over UDP the text that may be shown, with the lengths put right.
func (t *tool) keep(b []byte, p packet) []byte {
	data := b[min(p.data, len(b)):max(min(p.data, len(b)), min(p.end, len(b)))]
	out := slices.Clone(b[:min(p.data, len(b))])
	if p.proto != udpProto || p.part || !t.signalling(p, data) {
		return out
	}
	text := strings.ReplaceAll(trace.Redact(string(data)), "\n", "\r\n")
	if len(out)+len(text)-p.l3 > 65535 {
		return out
	}
	udp := out[p.l4:]
	binary.BigEndian.PutUint16(udp[4:], uint16(8+len(text))) //nolint:gosec // bounded above
	udp[6], udp[7] = 0, 0                                    // no checksum: the text is not the one that was sent
	ip := out[p.l3:]
	if p.src.Is4() {
		binary.BigEndian.PutUint16(ip[2:], uint16(len(out)-p.l3+len(text))) //nolint:gosec // bounded above
		ip[10], ip[11] = 0, 0
		binary.BigEndian.PutUint16(ip[10:], checksum(ip[:p.l4-p.l3]))
	} else {
		binary.BigEndian.PutUint16(ip[4:], uint16(len(out)-p.l3-40+len(text))) //nolint:gosec // bounded above
	}
	return append(out, text...)
}

func (t *tool) line(at time.Time, b []byte, p packet) string {
	proto := map[byte]string{udpProto: "udp", tcpProto: "tcp", icmpProto: "icmp", icmp6: "icmp"}[p.proto]
	if proto == "" {
		proto = "protocol " + strconv.Itoa(int(p.proto))
	}
	end := func(a netip.Addr, port int) string {
		if port == 0 {
			return a.String()
		}
		return net.JoinHostPort(a.String(), strconv.Itoa(port))
	}
	s := fmt.Sprintf("%s %s > %s %s", at.UTC().Format("15:04:05.000"), end(p.src, p.sport), end(p.dst, p.dport), proto)
	if p.proto == tcpProto && !p.part {
		for _, f := range []struct {
			bit  byte
			name string
		}{{2, "SYN"}, {16, "ACK"}, {1, "FIN"}, {4, "RST"}} {
			if p.flags&f.bit != 0 {
				s += " " + f.name
			}
		}
	}
	if p.info != "" {
		s += " " + p.info
	}
	if p.frag {
		s += " fragment"
	}
	data := b[min(p.data, len(b)):max(min(p.data, len(b)), min(p.end, len(b)))]
	s += fmt.Sprintf(" %d bytes", max(0, p.size-p.data))
	if (p.proto == udpProto || p.proto == tcpProto) && t.signalling(p, data) {
		first, _, _ := strings.Cut(string(data), "\r\n")
		first, _, _ = strings.Cut(trace.Redact(first), "\n")
		s += "  " + safe(first)
	}
	return s
}

const snap = 65535

// pcapHead starts a file in the pcap format, with nanoseconds, for Ethernet.
func pcapHead() []byte {
	b := binary.LittleEndian.AppendUint32(nil, 0xa1b23c4d)
	b = binary.LittleEndian.AppendUint16(b, 2)
	b = binary.LittleEndian.AppendUint16(b, 4)
	b = append(b, make([]byte, 8)...)
	b = binary.LittleEndian.AppendUint32(b, snap)
	return binary.LittleEndian.AppendUint32(b, 1)
}

func record(at time.Time, b []byte, wire int) []byte {
	r := binary.LittleEndian.AppendUint32(nil, uint32(at.Unix()))      //nolint:gosec // until 2106
	r = binary.LittleEndian.AppendUint32(r, uint32(at.Nanosecond()))   //nolint:gosec // below 1e9
	r = binary.LittleEndian.AppendUint32(r, uint32(len(b)))            //nolint:gosec // at most 64 KiB
	r = binary.LittleEndian.AppendUint32(r, uint32(max(wire, len(b)))) //nolint:gosec // at most 64 KiB
	return append(r, b...)
}

// view is what a running capture has seen. The screen gets at most a few lines a second: the audio of one call alone is a hundred packets.
type view struct {
	t                  *tool
	file               io.Writer
	size               int
	seen, shown, saved int
	second             int64
	lines              int
	flows              map[string]int
	full               bool
	err                error
}

const (
	linesASecond = 20
	maxFlows     = 5000
)

func (v *view) take(at time.Time, b []byte, wire int) {
	p, ok := parse(b)
	if !ok || !v.t.wanted(p) || v.full || v.err != nil {
		return
	}
	v.seen++
	l := v.t.line(at, b, p)
	key := strings.Join(strings.Fields(l)[1:5], " ")
	if _, ok := v.flows[key]; ok || len(v.flows) < maxFlows {
		v.flows[key]++
	}
	if s := at.Unix(); s != v.second {
		v.second, v.lines = s, 0
	}
	if v.lines++; v.lines <= linesASecond {
		v.shown++
		v.t.say("%s", l)
	}
	if v.file == nil {
		return
	}
	r := record(at, v.t.keep(b, p), max(wire, p.size))
	if v.size+len(r) > console.MaxCaptureBytes {
		v.full = true
		return
	}
	if _, v.err = v.file.Write(r); v.err == nil {
		v.size += len(r)
		v.saved++
	}
}

func (t *tool) capture(ctx context.Context, file io.Writer) error {
	if !t.Save {
		file = nil
	} else if file == nil {
		return errors.New("there is no file to save to")
	}
	if t.Seconds < 1 || t.Seconds > console.MaxCaptureSeconds {
		t.Seconds = 60
	}
	end, cancel := context.WithTimeout(ctx, time.Duration(t.Seconds)*time.Second)
	defer cancel()
	v := &view{t: t, file: file, flows: map[string]int{}}
	if file != nil {
		if _, err := file.Write(pcapHead()); err != nil {
			return err
		}
	}
	t.say("The packets of %s for %d seconds. Ctrl-C ends it. What the packets carry is not shown.", t.Link, t.Seconds)
	if t.Port != 0 || t.Protocol != "" {
		t.say("Not shown with a port or a protocol: the later fragments of a packet, and IPv6 with extension headers. ICMP is shown with a port. What is not IP is never shown.")
	} else {
		t.say("What is not IP (ARP, for example) is not shown.")
	}
	lost, err := packets(end, t.Link, t.filter(), func(b []byte, wire int) {
		v.take(time.Now(), b, wire)
		if v.full || v.err != nil {
			cancel()
		}
	})
	if err != nil {
		return err
	}
	if v.err != nil {
		return errors.New("the file cannot be written")
	}
	t.say("---- %d packets, %d shown", v.seen, v.shown)
	if lost > 0 {
		t.say("%d packets were too many to look at.", lost)
	}
	type flow struct {
		name string
		n    int
	}
	var fs []flow
	for k, n := range v.flows {
		fs = append(fs, flow{k, n})
	}
	slices.SortFunc(fs, func(a, b flow) int {
		if a.n != b.n {
			return b.n - a.n
		}
		return strings.Compare(a.name, b.name)
	})
	for i, f := range fs {
		if i == 20 {
			t.say("  ... and %d more", len(fs)-i)
			break
		}
		t.say("  %8d  %s", f.n, f.name)
	}
	if v.full {
		t.say("The file has reached its largest size: the capture ended there.")
	}
	return nil
}
