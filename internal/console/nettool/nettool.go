// SPDX-License-Identifier: AGPL-3.0-only

// Package nettool is the network tools of the console (docs/CONSOLE.md, "Network tools"): written here in place of ping, traceroute, telnet, nmap and tcpdump, which all have
// options that run a program or write a file. It runs as a user of its own whose only right is to use raw packets, and gets checked values, never a line of text to read.
package nettool

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"syscall"
	"time"

	"github.com/tftsr-llc/tftsr-osbc/internal/console"
)

// Request is what one run does. The root helper makes it from the checked arguments of a command and from the configuration.
type Request struct {
	Tool string `json:"tool"`
	Host string `json:"host,omitempty"` // a name or an address; scan: also a network
	// Link binds what is sent to a link; From is the address it leaves from.
	Link      string `json:"link,omitempty"`
	From      string `json:"from,omitempty"`
	Count     int    `json:"count,omitempty"`
	Port      int    `json:"port,omitempty"`
	Ports     string `json:"ports,omitempty"`
	UDP       bool   `json:"udp,omitempty"`
	TLS       bool   `json:"tls,omitempty"`
	SIP       bool   `json:"sip,omitempty"`
	Record    string `json:"record,omitempty"`
	Server    string `json:"server,omitempty"`
	Transport string `json:"transport,omitempty"`
	// CA is the bundle a certificate is checked against, and Name the name it must have (sip-check of a trunk).
	CA   string `json:"ca,omitempty"`
	Name string `json:"name,omitempty"`
	// Peers are the hosts and networks whose media ports may carry calls: the trunks and this SBC. SIPPorts are the ports they speak SIP on.
	Peers []string `json:"peers,omitempty"`
	// NoPeers says that the peers could not be read: no UDP goes to a port that can be one for media.
	NoPeers bool `json:"no_peers,omitempty"`
	// Known are the last known addresses of the names (lower case) that no name server answers for now, the one the calls go to first.
	Known    map[string][]string `json:"known,omitempty"`
	SIPPorts []int               `json:"sip_ports,omitempty"`
	Protocol string              `json:"protocol,omitempty"`
	Seconds  int                 `json:"seconds,omitempty"`
	Save     bool                `json:"save,omitempty"` // the file is descriptor 3
}

// Read reads the request, strictly.
func Read(r io.Reader) (Request, error) {
	var q Request
	d := json.NewDecoder(io.LimitReader(r, 4<<20))
	d.DisallowUnknownFields()
	if err := d.Decode(&q); err != nil {
		return Request{}, errors.New("the request is not valid")
	}
	return q, nil
}

type tool struct {
	Request
	out io.Writer
	// pace is the time between two packets of a UDP scan, and wait how long an answer is waited for; the tests shorten both
	pace, wait time.Duration
	// dial is set by the tests in the place of a real connection.
	dial func(ctx context.Context, address string) (net.Conn, error)
	// unresolved is why the name was not found when its last known address is used
	unresolved string
}

func (t *tool) connect(ctx context.Context, address string) (net.Conn, error) {
	if t.dial != nil {
		return t.dial(ctx, address)
	}
	return t.dialer("tcp").DialContext(ctx, "tcp", address)
}

func (t *tool) say(format string, a ...any) {
	_, _ = fmt.Fprintf(t.out, format+"\n", a...)
}

// safe is a text from the far end, for one line of the screen.
func safe(s string) string { return console.CleanLine(s, 200) }

// Run does what the request says and writes the result as text. file is where a capture is saved.
func Run(ctx context.Context, q Request, out io.Writer, file io.Writer) error {
	t := &tool{Request: q, out: out, pace: 1100 * time.Millisecond, wait: 3 * time.Second}
	switch q.Tool {
	case "ping":
		return t.ping(ctx)
	case "trace-route":
		return t.traceRoute(ctx)
	case "lookup":
		return t.lookup(ctx)
	case "port-check":
		return t.portCheck(ctx)
	case "sip-check":
		return t.sipCheck(ctx)
	case "scan":
		return t.scan(ctx)
	case "capture":
		return t.capture(ctx, file)
	}
	return errors.New("there is no such tool")
}

// dialer leaves by the link and from the address that were asked for.
func (t *tool) dialer(network string) *net.Dialer {
	d := &net.Dialer{Timeout: t.wait, Control: t.control, KeepAlive: -1}
	if a, err := netip.ParseAddr(t.From); err == nil {
		if strings.HasPrefix(network, "udp") {
			d.LocalAddr = net.UDPAddrFromAddrPort(netip.AddrPortFrom(a, 0))
		} else {
			d.LocalAddr = net.TCPAddrFromAddrPort(netip.AddrPortFrom(a, 0))
		}
	}
	return d
}

func (t *tool) control(_, _ string, c syscall.RawConn) error {
	if t.Link == "" {
		return nil
	}
	var err error
	if cerr := c.Control(func(fd uintptr) { err = bindLink(fd, t.Link) }); cerr != nil {
		return cerr
	}
	if err != nil {
		return fmt.Errorf("the link %s cannot be used: see show links", t.Link)
	}
	return nil
}

func (t *tool) resolver() *net.Resolver {
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
		if t.Server != "" {
			address = net.JoinHostPort(t.Server, "53")
		}
		d := &net.Dialer{Timeout: 5 * time.Second, Control: t.control}
		return d.DialContext(ctx, network, address)
	}}
}

// known gives the last known addresses of a name that does not resolve now.
func (t *tool) known(host string) (out []netip.Addr) {
	for _, s := range t.Known[strings.TrimSuffix(strings.ToLower(host), ".")] {
		if a, err := netip.ParseAddr(s); err == nil {
			out = append(out, a.Unmap())
		}
	}
	return out
}

// resolve gives the addresses of the host. A name is told with the address that is used.
func (t *tool) resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	if a, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{a.Unmap()}, nil
	}
	r := &tool{Request: Request{}}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	as, err := r.resolver().LookupNetIP(ctx, "ip", host)
	if err != nil || len(as) == 0 {
		as = t.known(host) // where the calls go
		if len(as) == 0 {
			return nil, fmt.Errorf("the name %s was not found: %s", host, dnsWhy(err))
		}
		t.unresolved = dnsWhy(err)
	}
	for i := range as {
		as[i] = as[i].Unmap()
	}
	from, ferr := netip.ParseAddr(t.From)
	if ferr == nil {
		for _, a := range as {
			if a.Is4() == from.Is4() {
				return []netip.Addr{a}, nil
			}
		}
		return nil, errors.New("the host has no address of the same kind (IPv4 or IPv6) as the address of this SBC")
	}
	return as, nil
}

// reach finds the one address of the host and says which one it is.
func (t *tool) reach(ctx context.Context) (netip.Addr, error) {
	as, err := t.resolve(ctx, t.Host)
	if err != nil {
		return netip.Addr{}, err
	}
	switch {
	case t.unresolved != "":
		t.say("%s: %s. Its last known address, where the calls go, is %s", t.Host, t.unresolved, as[0])
	case as[0].String() != t.Host:
		t.say("%s is %s", t.Host, as[0])
	}
	return as[0], nil
}

// why is an error of the network in plain words.
func why(err error) string {
	var ne net.Error
	switch {
	case errors.Is(err, syscall.ECONNREFUSED):
		return "closed: the host refuses the port"
	case errors.Is(err, syscall.EHOSTUNREACH):
		return "the host cannot be reached"
	case errors.Is(err, syscall.ENETUNREACH):
		return "there is no route to the network"
	case errors.Is(err, syscall.EACCES), errors.Is(err, syscall.EPERM):
		return "refused by a filter"
	case errors.Is(err, os.ErrDeadlineExceeded), errors.Is(err, context.DeadlineExceeded), errors.As(err, &ne) && ne.Timeout():
		return "no answer: a filter drops it, or the host is off"
	case errors.Is(err, syscall.ECONNRESET), errors.Is(err, io.EOF):
		return "the far end closed the connection"
	case err == nil:
		return "no answer"
	}
	return safe(err.Error())
}

func dnsWhy(err error) string {
	var de *net.DNSError
	if errors.As(err, &de) {
		if de.IsNotFound {
			return "the name servers do not know it"
		}
		if de.IsTimeout {
			return "no name server answered"
		}
		return safe(de.Err)
	}
	return why(err)
}

// sleep waits, or ends with the login.
func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func (t *tool) lookup(ctx context.Context) error {
	r := t.resolver()
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	var lines []string
	var err error
	add := func(format string, a ...any) { lines = append(lines, fmt.Sprintf(format, a...)) }
	switch t.Record {
	case "", "address":
		if a, perr := netip.ParseAddr(t.Host); perr == nil {
			t.Host = a.String()
			t.Record = "name"
			return t.lookup(ctx)
		}
		var as []netip.Addr
		as, err = r.LookupNetIP(ctx, "ip", t.Host)
		for _, a := range as {
			add("address  %s", a.Unmap())
		}
	case "name":
		var ns []string
		ns, err = r.LookupAddr(ctx, t.Host)
		for _, n := range ns {
			add("name     %s", safe(n))
		}
	case "srv":
		var ss []*net.SRV
		_, ss, err = r.LookupSRV(ctx, "", "", t.Host)
		for _, s := range ss {
			add("srv      priority %d weight %d  %s port %d", s.Priority, s.Weight, safe(s.Target), s.Port)
		}
	case "mx":
		var ms []*net.MX
		ms, err = r.LookupMX(ctx, t.Host)
		for _, m := range ms {
			add("mx       %d %s", m.Pref, safe(m.Host))
		}
	case "txt":
		var ts []string
		ts, err = r.LookupTXT(ctx, t.Host)
		for _, s := range ts {
			add("txt      %s", safe(s))
		}
	case "naptr":
		lines, err = t.naptr(ctx)
	default:
		return errors.New("there is no such type")
	}
	if len(lines) == 0 {
		if k := t.known(t.Host); len(k) > 0 && t.Record != "name" {
			return fmt.Errorf("nothing was found: %s. Calls go to its last known address, %s", dnsWhy(err), k[0])
		}
		return fmt.Errorf("nothing was found: %s", dnsWhy(err))
	}
	for i, l := range lines {
		if i == 50 {
			t.say("... and %d more", len(lines)-i)
			break
		}
		t.say("%s", l)
	}
	return nil
}
