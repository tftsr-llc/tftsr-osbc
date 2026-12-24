// SPDX-License-Identifier: AGPL-3.0-only

// Package hostdns finds the addresses of the host names of the configuration for the signalling service, and keeps the last known ones (docs/CONFIG.md, host
// names). The program osbc-dns runs it: a timer process of Kamailio starts it, never a process that handles a packet.
package hostdns

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Verdict is what a lookup of one family of addresses of a name says. getent does not tell a name that is gone from a name server that is silent, and the
// difference decides how long the last known addresses may send calls.
type Verdict string

const (
	Answered Verdict = "answered" // at least one address
	Gone     Verdict = "gone"     // the server says that the name does not exist, or has no address of the family
	Silent   Verdict = "silent"   // no answer, or an answer that says nothing about the name (SERVFAIL, REFUSED)
)

// Result is the answer for one family.
type Result struct {
	Verdict Verdict
	Addrs   []netip.Addr
	Hosts   bool // from /etc/hosts
}

const (
	maxAddrs    = 64
	maxServers  = 3
	defaultWait = 2 * time.Second // of one question to one server
	maxWait     = 5 * time.Second
	defaultTry  = 2
	maxTry      = 3
	typeA       = 1
	typeCNAME   = 5
	typeAAAA    = 28
)

// Resolver asks the name servers of a resolv.conf.
type Resolver struct {
	hosts   map[string][]netip.Addr
	servers []string
	search  []string
	wait    time.Duration
	tries   int
	tcp     bool
}

// NewResolver reads the two files. A resolv.conf that is not there means the name server of this host, as for every other program.
func NewResolver(hostsFile, resolvConf string) *Resolver {
	r := &Resolver{hosts: map[string][]netip.Addr{}, wait: defaultWait, tries: defaultTry}
	if b, err := os.ReadFile(hostsFile); err == nil { //nolint:gosec // a system file named by the program
		for l := range bytes.Lines(b) {
			f := strings.Fields(strings.SplitN(string(l), "#", 2)[0])
			if len(f) < 2 {
				continue
			}
			ip, err := netip.ParseAddr(f[0])
			if err != nil {
				continue
			}
			for _, n := range f[1:] {
				n = strings.ToLower(strings.TrimSuffix(n, "."))
				if !slices.Contains(r.hosts[n], ip) {
					r.hosts[n] = append(r.hosts[n], ip)
				}
			}
		}
	}
	if b, err := os.ReadFile(resolvConf); err == nil { //nolint:gosec // as above
		r.conf(b)
	}
	if len(r.servers) == 0 {
		r.servers = []string{"127.0.0.1:53"}
	}
	return r
}

func (r *Resolver) conf(b []byte) {
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 2 || f[0][0] == '#' || f[0][0] == ';' {
			continue
		}
		switch f[0] {
		case "nameserver":
			if ip, err := netip.ParseAddr(f[1]); err == nil && len(r.servers) < maxServers {
				r.servers = append(r.servers, netip.AddrPortFrom(ip, 53).String())
			}
		case "domain":
			r.search = []string{strings.Trim(f[1], ".")}
		case "search":
			r.search = nil
			for _, d := range f[1:] {
				if d = strings.Trim(d, "."); d != "" {
					r.search = append(r.search, d)
				}
			}
		case "options":
			for _, o := range f[1:] {
				k, v, _ := strings.Cut(o, ":")
				n, err := strconv.Atoi(v)
				switch {
				case k == "use-vc":
					r.tcp = true
				case err != nil || n < 0:
				case k == "timeout" && n > 0:
					r.wait = min(time.Duration(n)*time.Second, maxWait)
				case k == "attempts" && n > 0:
					r.tries = min(n, maxTry)
				}
			}
		}
	}
}

// Lookup finds the addresses of the family (4 or 6) of a name: those of /etc/hosts, or what the name servers say.
func (r *Resolver) Lookup(ctx context.Context, name string, family int) Result {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	if ips, ok := r.hosts[name]; ok {
		var out []netip.Addr
		for _, ip := range ips {
			if familyOf(ip) == family {
				out = append(out, ip)
			}
		}
		if len(out) == 0 {
			return Result{Verdict: Gone, Hosts: true}
		}
		return Result{Answered, out[:min(len(out), maxAddrs)], true}
	}
	names := []string{name}
	// The name of a trunk is a full name: with a dot in it the search list is not used, whatever ndots says. A name server that answers "carrier.example has no
	// address" must not send the calls to a carrier.example.customer.example that a wildcard record knows.
	if !strings.Contains(name, ".") {
		names = nil
		for _, d := range r.search {
			names = append(names, name+"."+d)
		}
		names = append(names, name)
	}
	for _, n := range names {
		// a name nobody answered for ends the search: a name of the search list that exists is another name, not this one
		if res := r.ask(ctx, n, family); res.Verdict != Gone {
			return res
		}
	}
	return Result{Verdict: Gone}
}

// InFull is the name of the search list that a name with a dot in it stands for, "" when there is none. It is for a message only: a resolver that uses the list for
// such names has found it so far, and this one does not (Lookup).
func (r *Resolver) InFull(ctx context.Context, name string, families []int) string {
	name = strings.ToLower(name)
	if _, ok := r.hosts[name]; ok || !strings.Contains(name, ".") || strings.HasSuffix(name, ".") {
		return ""
	}
	for _, d := range r.search {
		for _, f := range families {
			if r.ask(ctx, name+"."+d, f).Verdict == Answered {
				return name + "." + d
			}
		}
	}
	return ""
}

func familyOf(ip netip.Addr) int {
	if ip.Is4() {
		return 4
	}
	return 6
}

// ask puts the question to each server in turn until one knows.
func (r *Resolver) ask(ctx context.Context, name string, family int) Result {
	qtype := uint16(typeA)
	if family == 6 {
		qtype = typeAAAA
	}
	for range r.tries {
		for _, s := range r.servers {
			if ctx.Err() != nil {
				return Result{Verdict: Silent}
			}
			addrs, known, truncated, err := r.exchange(ctx, s, name, qtype, r.tcp)
			if err == nil && truncated && !r.tcp {
				addrs, known, _, err = r.exchange(ctx, s, name, qtype, true)
			}
			switch {
			case err != nil || !known:
			case len(addrs) == 0:
				return Result{Verdict: Gone}
			default:
				return Result{Verdict: Answered, Addrs: addrs[:min(len(addrs), maxAddrs)]}
			}
		}
	}
	return Result{Verdict: Silent}
}

// exchange is one question to one server from a socket (and so a port) of its own. known says that the answer decides whether the name has addresses.
func (r *Resolver) exchange(ctx context.Context, server, name string, qtype uint16, tcp bool) (addrs []netip.Addr, known, truncated bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, r.wait)
	defer cancel()
	var id [2]byte
	if _, err := rand.Read(id[:]); err != nil {
		return nil, false, false, err
	}
	q, err := question(binary.BigEndian.Uint16(id[:]), name, qtype)
	if err != nil {
		return nil, false, false, err
	}
	network := "udp"
	if tcp {
		network = "tcp"
	}
	conn, err := (&net.Dialer{}).DialContext(ctx, network, server)
	if err != nil {
		return nil, false, false, err
	}
	defer func() { _ = conn.Close() }()
	end, _ := ctx.Deadline()
	if err := conn.SetDeadline(end); err != nil {
		return nil, false, false, err
	}
	if tcp {
		if _, err := conn.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(q))), q...)); err != nil { //nolint:gosec // a question is below 300 bytes
			return nil, false, false, err
		}
		var l [2]byte
		if _, err := io.ReadFull(conn, l[:]); err != nil {
			return nil, false, false, err
		}
		b := make([]byte, binary.BigEndian.Uint16(l[:]))
		if _, err := io.ReadFull(conn, b); err != nil {
			return nil, false, false, err
		}
		return answer(b, q, name, qtype)
	}
	if _, err := conn.Write(q); err != nil {
		return nil, false, false, err
	}
	b := make([]byte, 65535)
	for { // what is no answer to this question is not listened to, and the wait goes on
		n, err := conn.Read(b)
		if err != nil {
			return nil, false, false, err
		}
		if addrs, known, truncated, err := answer(b[:n], q, name, qtype); !errors.Is(err, errOther) {
			return addrs, known, truncated, err
		}
	}
}

var (
	errOther  = errors.New("hostdns: not an answer to the question")
	errBroken = errors.New("hostdns: an answer that cannot be read")
)

// question is the message that asks for the records of a type of a name, with recursion.
func question(id uint16, name string, qtype uint16) ([]byte, error) {
	b := binary.BigEndian.AppendUint16(nil, id)
	b = append(b, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0)
	if len(name) > 253 {
		return nil, errBroken
	}
	for l := range strings.SplitSeq(name, ".") {
		if l == "" || len(l) > 63 {
			return nil, errBroken
		}
		b = append(append(b, byte(len(l))), l...) //nolint:gosec // at most 63
	}
	b = append(b, 0)
	return append(binary.BigEndian.AppendUint16(b, qtype), 0, 1), nil
}

// answer reads the message b as the answer to the question q.
func answer(b, q []byte, name string, qtype uint16) (addrs []netip.Addr, known, truncated bool, err error) {
	if len(b) < len(q) || b[0] != q[0] || b[1] != q[1] || b[2]&0xf8 != 0x80 || binary.BigEndian.Uint16(b[4:]) != 1 || !strings.EqualFold(string(b[12:len(q)]), string(q[12:])) {
		return nil, false, false, errOther
	}
	if b[2]&2 != 0 {
		return nil, false, true, nil
	}
	switch b[3] & 0xf {
	case 0:
	case 3:
		return nil, true, false, nil
	default:
		return nil, false, false, nil
	}
	count := int(binary.BigEndian.Uint16(b[6:]))
	at := len(q)
	aliases := map[string]string{}
	found := map[string][]netip.Addr{}
	for range count {
		owner, next, ok := readName(b, at)
		if !ok || next+10 > len(b) {
			return nil, false, false, errBroken
		}
		typ, class, l := binary.BigEndian.Uint16(b[next:]), binary.BigEndian.Uint16(b[next+2:]), int(binary.BigEndian.Uint16(b[next+8:]))
		data := next + 10
		if at = data + l; at > len(b) {
			return nil, false, false, errBroken
		}
		switch {
		case class != 1:
		case typ == typeCNAME:
			to, _, ok := readName(b, data)
			if !ok {
				return nil, false, false, errBroken
			}
			aliases[owner] = to
		case typ == qtype:
			ip, ok := netip.AddrFromSlice(b[data:at])
			if !ok || qtype == typeA && !ip.Is4() || qtype == typeAAAA && !ip.Is6() {
				return nil, false, false, errBroken
			}
			found[owner] = append(found[owner], ip)
		}
	}
	// only the records of the name itself, or of the name its aliases lead to
	for range 16 {
		to, ok := aliases[name]
		if !ok {
			break
		}
		name = to
	}
	addrs = found[name]
	// nothing, from a server that neither answers for the zone nor asks others: a referral, which says nothing about the name
	if len(addrs) == 0 && b[2]&4 == 0 && b[3]&0x80 == 0 {
		return nil, false, false, nil
	}
	return addrs, true, false, nil
}

// readName reads a name, in lower case, and where what follows it begins.
func readName(b []byte, at int) (name string, next int, ok bool) {
	var labels []string
	for range 128 {
		if at >= len(b) {
			return "", 0, false
		}
		n := int(b[at])
		switch {
		case n == 0:
			if next == 0 {
				next = at + 1
			}
			return strings.ToLower(strings.Join(labels, ".")), next, true
		case n&0xc0 == 0xc0:
			if at+1 >= len(b) {
				return "", 0, false
			}
			if next == 0 {
				next = at + 2
			}
			at = (n&0x3f)<<8 | int(b[at+1])
		case n&0xc0 != 0 || at+1+n > len(b):
			return "", 0, false
		default:
			labels = append(labels, string(b[at+1:at+1+n]))
			at += 1 + n
		}
	}
	return "", 0, false
}
