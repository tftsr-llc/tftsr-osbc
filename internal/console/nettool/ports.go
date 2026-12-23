// SPDX-License-Identifier: AGPL-3.0-only

package nettool

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/console"
)

func (t *tool) portCheck(ctx context.Context) error {
	to, err := t.reach(ctx)
	if err != nil {
		return err
	}
	at := net.JoinHostPort(to.String(), strconv.Itoa(t.Port))
	if t.UDP {
		if err := t.spare(ctx, to, []int{t.Port}); err != nil {
			return err
		}
		if t.Port >= 10000 {
			t.say("Mind that a high UDP port can be a media port: one small datagram goes to it.")
		}
		what, reply, err := t.udp(ctx, to, t.Port)
		if err != nil {
			return err
		}
		t.say("%s udp: %s", at, what)
		if reply != "" {
			t.say("  %s", reply)
		}
		t.note(t.Port, what)
		return nil
	}
	start := time.Now()
	c, err := t.dialer("tcp").DialContext(ctx, "tcp", at)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		t.say("%s tcp: %s", at, why(err))
		return nil
	}
	defer func() { _ = c.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	t.say("%s tcp: open, after %s", at, ms(time.Since(start)))
	if t.TLS || (t.SIP && t.Port == 5061) {
		s, err := t.secure(ctx, c)
		if err != nil {
			return err
		}
		if s == nil {
			return nil
		}
		c = s
	}
	if t.SIP {
		transport := "tcp"
		if _, ok := c.(*tls.Conn); ok {
			transport = "tls"
		}
		t.options(c, transport, to, t.Port)
		return nil
	}
	b := make([]byte, 256)
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if n, _ := c.Read(b); n > 0 {
		t.say("  it says: %s", safe(string(b[:n])))
	}
	return nil
}

const noClientCert = "  Many SIP peers ask for a client certificate, which this check does not have."

// remote says that the far end ended TLS with an alert.
func remote(err error) bool {
	var oe *net.OpError
	return errors.As(err, &oe) && oe.Op == "remote error"
}

// secure starts TLS, and says what certificate the far end shows. A far end that does not fit is told, not trusted: nothing but an OPTIONS follows.
func (t *tool) secure(ctx context.Context, c net.Conn) (net.Conn, error) {
	name := t.Name
	if name == "" {
		name = t.Host
	}
	conf := &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12} //nolint:gosec // the certificate is checked below, and what is wrong with it is what the operator wants to know
	if _, err := netip.ParseAddr(name); err != nil {
		conf.ServerName = name
	}
	s := tls.Client(c, conf)
	hctx, cancel := context.WithTimeout(ctx, 2*t.wait)
	defer cancel()
	if err := s.HandshakeContext(hctx); err != nil {
		if remote(err) {
			t.say("  TLS: the far end refuses it: %s", safe(err.Error()))
			t.say(noClientCert)
		} else {
			t.say("  TLS: it does not work: %s", why(err))
		}
		return nil, nil
	}
	st := s.ConnectionState()
	t.say("  TLS: %s, %s", tls.VersionName(st.Version), tls.CipherSuiteName(st.CipherSuite))
	leaf := st.PeerCertificates[0]
	t.say("  certificate: %s, from %s, valid %s to %s", safe(leaf.Subject.String()), safe(leaf.Issuer.String()), leaf.NotBefore.UTC().Format("2006-01-02"), leaf.NotAfter.UTC().Format("2006-01-02"))
	opt := x509.VerifyOptions{Intermediates: x509.NewCertPool()}
	for _, i := range st.PeerCertificates[1:] {
		opt.Intermediates.AddCert(i)
	}
	by := "the authorities of the system"
	if t.CA != "" {
		opt.Roots = x509.NewCertPool()
		opt.Roots.AppendCertsFromPEM([]byte(t.CA))
		by = "the CA file of the trunk"
	}
	if _, err := leaf.Verify(opt); err != nil {
		t.say("  check: NOT trusted by %s: %s", by, safe(err.Error()))
	} else {
		t.say("  check: trusted by %s", by)
	}
	if err := leaf.VerifyHostname(name); err != nil {
		t.say("  name: it does NOT name %s", name)
	} else {
		t.say("  name: it names %s", name)
	}
	return s, nil
}

const (
	udpAnswers = "answers"
	udpClosed  = "closed (the host says that nothing listens there)"
	udpSilent  = "no answer: open, filtered or lost"
)

// spare keeps UDP away from the ports on which a peer, or this SBC, may have the audio of a call that is up.
func (t *tool) spare(ctx context.Context, to netip.Addr, ports []int) error {
	peer := false
	for _, p := range t.Peers {
		as, err := (&tool{}).resolve(ctx, p)
		if err == nil && slices.Contains(as, to) {
			peer = true
			break
		}
	}
	if !peer {
		return nil
	}
	for _, p := range ports {
		if p >= 1024 && p != 5060 && !slices.Contains(t.SIPPorts, p) {
			return fmt.Errorf("%s is a peer of this SBC or the SBC itself, and udp port %d can carry the audio of a call: nothing was sent", to, p)
		}
	}
	return nil
}

func (t *tool) sipPort(p int) bool {
	return t.SIP || p == 5060 || slices.Contains(t.SIPPorts, p)
}

// udp asks one port, twice at most.
func (t *tool) udp(ctx context.Context, to netip.Addr, port int) (what, reply string, err error) {
	at := net.JoinHostPort(to.String(), strconv.Itoa(port))
	for range 2 {
		if ctx.Err() != nil {
			return "", "", ctx.Err()
		}
		c, err := t.dialer("udp").DialContext(ctx, "udp", at)
		if err != nil {
			return "", "", errors.New(why(err))
		}
		stop := context.AfterFunc(ctx, func() { _ = c.Close() })
		var ask []byte
		var id string
		switch {
		case t.sipPort(port):
			ask, id = options("udp", localOf(c), to, port)
		case port == 53:
			ask, _ = query(0x4f53, ".", 2) // the name servers of the root
		case port == 123:
			ask = make([]byte, 48)
			ask[0] = 0x23 // version 4, a client
		}
		b := make([]byte, 4096)
		_ = c.SetDeadline(time.Now().Add(t.wait))
		_, err = c.Write(ask)
		n := 0
		if err == nil {
			n, err = c.Read(b)
		}
		stop()
		_ = c.Close()
		if ctx.Err() != nil {
			return "", "", ctx.Err()
		}
		var ne net.Error
		switch {
		case err == nil:
			if id != "" {
				return udpAnswers, status(string(b[:n]), id), nil
			}
			return udpAnswers, fmt.Sprintf("%d bytes came back", n), nil
		case errors.Is(err, syscall.ECONNREFUSED):
			return udpClosed, "", nil
		case errors.As(err, &ne) && ne.Timeout():
		default:
			return why(err), "", nil
		}
	}
	return udpSilent, "", nil
}

// note says of a port that nobody can test without an account that silence says nothing.
func (t *tool) note(port int, what string) {
	if what == udpSilent && (port == 161 || port == 162 || port == 514) {
		t.say("  SNMP and syslog do not answer strangers: silence is normal here.")
	}
}

func (t *tool) scan(ctx context.Context) error {
	ports, err := console.Ports(t.Ports)
	if err != nil {
		return err
	}
	var hosts []netip.Addr
	if p, perr := netip.ParsePrefix(t.Host); perr == nil {
		if console.Hosts(t.Host) > console.MaxScanHosts {
			return errors.New("the network is too large")
		}
		n := console.Hosts(t.Host)
		for a, i := p.Masked().Addr(), 0; i < n; a, i = a.Next(), i+1 {
			if a.Is4() && n > 2 && (i == 0 || i == n-1) {
				continue // the network itself, and its broadcast
			}
			hosts = append(hosts, a)
		}
	} else {
		a, err := t.reach(ctx)
		if err != nil {
			return err
		}
		hosts = []netip.Addr{a}
	}
	if t.UDP {
		return t.scanUDP(ctx, hosts, ports)
	}
	if len(ports) > console.MaxScanPorts || len(hosts)*len(ports) > console.MaxScanProbes {
		return errors.New("the scan is too large")
	}
	// one connection in 10 ms, 32 at once: a scan is not a flood
	const at, gap = 32, 10 * time.Millisecond
	t.say("TCP: %d connections, at most %s", len(hosts)*len(ports), (time.Duration(len(hosts)*len(ports))*max(gap, t.wait/at)).Round(time.Second)+t.wait)
	type hit struct {
		h, p int
	}
	var mu sync.Mutex
	var open []hit
	closed, silent := 0, 0
	slots := make(chan struct{}, at)
	var wg sync.WaitGroup
	tick := time.NewTicker(gap)
	defer tick.Stop()
loop:
	for pi, p := range ports {
		for hi, h := range hosts {
			select {
			case <-ctx.Done():
				break loop
			case <-tick.C:
			}
			select {
			case <-ctx.Done():
				break loop
			case slots <- struct{}{}:
			}
			wg.Add(1)
			go func() {
				defer func() { <-slots; wg.Done() }()
				c, err := t.dialer("tcp").DialContext(ctx, "tcp", net.JoinHostPort(h.String(), strconv.Itoa(p)))
				mu.Lock()
				defer mu.Unlock()
				switch {
				case err == nil:
					_ = c.Close()
					open = append(open, hit{hi, pi})
				case errors.Is(err, syscall.ECONNREFUSED):
					closed++
				default:
					silent++
				}
			}()
		}
	}
	wg.Wait()
	if ctx.Err() != nil {
		t.say("The scan was stopped. What it had found:")
	}
	slices.SortFunc(open, func(a, b hit) int {
		if a.h != b.h {
			return a.h - b.h
		}
		return a.p - b.p
	})
	last := -1
	var line []string
	flush := func() {
		if last >= 0 {
			t.say("%-40s open: %s", hosts[last], strings.Join(line, " "))
		}
		line = nil
	}
	for _, o := range open {
		if o.h != last {
			flush()
			last = o.h
		}
		line = append(line, strconv.Itoa(ports[o.p]))
	}
	flush()
	t.say("%d open, %d closed, %d no answer", len(open), closed, silent)
	return ctx.Err()
}

func (t *tool) scanUDP(ctx context.Context, hosts []netip.Addr, ports []int) error {
	n := len(hosts) * len(ports)
	if len(ports) > console.MaxUDPScanPorts || n > console.MaxUDPProbes {
		return errors.New("the scan is too large")
	}
	for _, h := range hosts {
		if err := t.spare(ctx, h, ports); err != nil {
			return err
		}
	}
	t.say("UDP: %d requests, one after the other, because hosts limit how often they say that a port is closed. This can take %s. Ctrl-C ends it.", n, (time.Duration(n) * (t.pace + 2*t.wait)).Round(time.Second))
	for _, h := range hosts {
		for _, p := range ports {
			what, reply, err := t.udp(ctx, h, p)
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if err != nil {
				what = err.Error()
			}
			t.say("%-40s %5d/udp  %s", h, p, what)
			if reply != "" {
				t.say("    %s", reply)
			}
			t.note(p, what)
			if err := sleep(ctx, t.pace); err != nil {
				return err
			}
		}
	}
	return nil
}
