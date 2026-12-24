// SPDX-License-Identifier: AGPL-3.0-only

package nettool

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"time"
)

// checksum is the one of the Internet protocols.
func checksum(b []byte) uint16 {
	var s uint32
	for i := 0; i+1 < len(b); i += 2 {
		s += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		s += uint32(b[len(b)-1]) << 8
	}
	for s > 0xffff {
		s = s>>16 + s&0xffff
	}
	return ^uint16(s) //nolint:gosec // at most 16 bits are left
}

const echoSize = 56

func echo(v6 bool, id, seq uint16) []byte {
	b := make([]byte, 8+echoSize)
	b[0] = 8
	if v6 {
		b[0] = 128
	}
	binary.BigEndian.PutUint16(b[4:], id)
	binary.BigEndian.PutUint16(b[6:], seq)
	if !v6 { // the kernel makes the one of IPv6
		binary.BigEndian.PutUint16(b[2:], checksum(b))
	}
	return b
}

type answer int

const (
	notOurs answer = iota
	echoReply
	timeExceeded
	unreachable
)

// readICMP says what a message is, when it answers the request with this id and number. An error message carries the start of the packet it is about.
func readICMP(v6 bool, b []byte, id, seq uint16) answer {
	if len(b) < 8 {
		return notOurs
	}
	reply, exceeded, unreach, request := byte(0), byte(11), byte(3), byte(8)
	if v6 {
		reply, exceeded, unreach, request = 129, 3, 1, 128
	}
	is := func(e []byte) bool {
		return len(e) >= 8 && binary.BigEndian.Uint16(e[4:]) == id && binary.BigEndian.Uint16(e[6:]) == seq
	}
	switch b[0] {
	case reply:
		if is(b) {
			return echoReply
		}
	case exceeded, unreach:
		in := b[8:]
		skip := 40
		if !v6 {
			if len(in) < 20 || in[0]>>4 != 4 || in[9] != 1 {
				return notOurs
			}
			skip = int(in[0]&0x0f) * 4
		} else if len(in) < 40 || in[6] != 58 {
			return notOurs
		}
		if len(in) < skip+8 || in[skip] != request || !is(in[skip:]) {
			return notOurs
		}
		if b[0] == exceeded {
			return timeExceeded
		}
		return unreachable
	}
	return notOurs
}

type pinger struct {
	c  *net.IPConn
	to netip.Addr
	id uint16
}

func (t *tool) pinger(ctx context.Context, to netip.Addr) (*pinger, error) {
	network, any := "ip4:icmp", "0.0.0.0"
	if to.Is6() {
		network, any = "ip6:ipv6-icmp", "::"
	}
	lc := net.ListenConfig{Control: t.control}
	pc, err := lc.ListenPacket(ctx, network, any)
	if err != nil {
		return nil, fmt.Errorf("echo requests cannot be sent: %w", err)
	}
	c, ok := pc.(*net.IPConn)
	if !ok {
		_ = pc.Close()
		return nil, errors.New("echo requests cannot be sent")
	}
	return &pinger{c: c, to: to, id: uint16(rand.Uint32())}, nil //nolint:gosec // it tells the answers of two runs apart; cut on purpose
}

// one sends one request and waits for what answers it.
func (p *pinger) one(ctx context.Context, seq uint16, wait time.Duration) (from netip.Addr, what answer, took time.Duration, err error) {
	start := time.Now()
	if _, err := p.c.WriteToIP(echo(p.to.Is6(), p.id, seq), &net.IPAddr{IP: p.to.AsSlice()}); err != nil {
		return from, notOurs, 0, err
	}
	end := start.Add(wait)
	b := make([]byte, 1500)
	for {
		if ctx.Err() != nil {
			return from, notOurs, 0, ctx.Err()
		}
		until := time.Now().Add(200 * time.Millisecond) // the end of the login is seen soon
		if until.After(end) {
			until = end
		}
		_ = p.c.SetReadDeadline(until)
		n, a, err := p.c.ReadFromIP(b)
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				if time.Now().Before(end) {
					continue
				}
				return from, notOurs, 0, nil
			}
			return from, notOurs, 0, err
		}
		if w := readICMP(p.to.Is6(), b[:n], p.id, seq); w != notOurs {
			f, _ := netip.AddrFromSlice(a.IP)
			return f.Unmap(), w, time.Since(start), nil
		}
	}
}

func ms(d time.Duration) string { return fmt.Sprintf("%.1f ms", float64(d.Microseconds())/1000) }

func (t *tool) ping(ctx context.Context) error {
	to, err := t.reach(ctx)
	if err != nil {
		return err
	}
	p, err := t.pinger(ctx, to)
	if err != nil {
		return err
	}
	defer func() { _ = p.c.Close() }()
	count := t.Count
	if count < 1 || count > 20 {
		count = 4
	}
	got := 0
	for i := 1; i <= count; i++ {
		start := time.Now()
		from, what, took, err := p.one(ctx, uint16(i), t.wait) //nolint:gosec // at most 20
		switch {
		case ctx.Err() != nil:
			return ctx.Err()
		case err != nil:
			t.say("%2d  %s", i, why(err))
		case what == echoReply:
			got++
			t.say("%2d  answer from %s after %s", i, from, ms(took))
		case what == notOurs:
			t.say("%2d  no answer", i)
		default:
			t.say("%2d  %s says that the host cannot be reached", i, from)
		}
		if i < count {
			if err := sleep(ctx, time.Second-time.Since(start)); err != nil {
				return err
			}
		}
	}
	t.say("%d of %d answered", got, count)
	if got == 0 {
		t.say("Many hosts and firewalls do not answer echo requests: net port-check says more.")
	}
	return nil
}

func (t *tool) traceRoute(ctx context.Context) error {
	to, err := t.reach(ctx)
	if err != nil {
		return err
	}
	p, err := t.pinger(ctx, to)
	if err != nil {
		return err
	}
	defer func() { _ = p.c.Close() }()
	silent := 0
	for hop := 1; hop <= 30; hop++ {
		if err := setHops(p.c, to.Is6(), hop); err != nil {
			return err
		}
		var from netip.Addr
		var what answer
		var took time.Duration
		for try := range 2 {
			from, what, took, err = p.one(ctx, uint16(hop*2+try), 2*time.Second) //nolint:gosec // at most 61
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if err != nil {
				return errors.New(why(err))
			}
			if what != notOurs {
				break
			}
		}
		if what == notOurs {
			t.say("%2d  no answer", hop)
			if silent++; silent == 6 {
				t.say("Six routers in a row do not answer: it stops here.")
				return nil
			}
			continue
		}
		silent = 0
		t.say("%2d  %-40s %s", hop, from, ms(took))
		if what == echoReply {
			t.say("The host is reached.")
			return nil
		}
		if what == unreachable {
			t.say("This router says that the host cannot be reached.")
			return nil
		}
	}
	return nil
}
