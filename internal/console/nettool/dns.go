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
	"os"
	"strings"
	"time"
)

const typeNAPTR = 35

// query is a DNS question with one name.
func query(id uint16, name string, typ uint16) ([]byte, error) {
	b := binary.BigEndian.AppendUint16(nil, id)
	b = append(b, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0) // recursion wanted, one question
	for _, l := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		if name == "." { // the root
			break
		}
		if len(l) == 0 || len(l) > 63 {
			return nil, errors.New("this is not a name")
		}
		b = append(append(b, byte(len(l))), l...) //nolint:gosec // at most 63
	}
	b = append(b, 0)
	b = binary.BigEndian.AppendUint16(b, typ)
	return binary.BigEndian.AppendUint16(b, 1), nil
}

var errDNS = errors.New("the answer cannot be read")

// dnsName reads a name at i and gives where the next field starts.
func dnsName(b []byte, i int) (string, int, error) {
	var out []string
	next, jumps, total := -1, 0, 0
	for {
		if i >= len(b) {
			return "", 0, errDNS
		}
		n := int(b[i])
		switch {
		case n == 0:
			if next < 0 {
				next = i + 1
			}
			return strings.Join(out, ".") + ".", next, nil
		case n&0xc0 == 0xc0:
			if i+1 >= len(b) || jumps == 10 {
				return "", 0, errDNS
			}
			if next < 0 {
				next = i + 2
			}
			jumps++
			i = (n&0x3f)<<8 | int(b[i+1])
		case n > 63 || i+1+n > len(b) || total > 255:
			return "", 0, errDNS
		default:
			out = append(out, string(b[i+1:i+1+n]))
			total += n + 1
			i += 1 + n
		}
	}
}

// naptrs reads the NAPTR records of an answer: they say by which transport a domain takes SIP.
func naptrs(b []byte, id uint16) ([]string, error) {
	if len(b) < 12 || binary.BigEndian.Uint16(b) != id || b[2]&0x80 == 0 {
		return nil, errDNS
	}
	if rc := b[3] & 0x0f; rc != 0 {
		return nil, fmt.Errorf("the name server answers with the error %d", rc)
	}
	qd, an := int(binary.BigEndian.Uint16(b[4:])), int(binary.BigEndian.Uint16(b[6:]))
	i := 12
	for ; qd > 0; qd-- {
		_, n, err := dnsName(b, i)
		if err != nil {
			return nil, err
		}
		i = n + 4
	}
	var out []string
	for ; an > 0; an-- {
		_, n, err := dnsName(b, i)
		if err != nil {
			return nil, err
		}
		if n+10 > len(b) {
			return nil, errDNS
		}
		typ, l := binary.BigEndian.Uint16(b[n:]), int(binary.BigEndian.Uint16(b[n+8:]))
		d, end := n+10, n+10+l
		if end > len(b) {
			return nil, errDNS
		}
		i = end
		if typ != typeNAPTR {
			continue
		}
		if l < 4 {
			return nil, errDNS
		}
		order, pref := binary.BigEndian.Uint16(b[d:]), binary.BigEndian.Uint16(b[d+2:])
		d += 4
		var f [3]string
		for k := range f {
			if d >= end || d+1+int(b[d]) > end {
				return nil, errDNS
			}
			f[k] = string(b[d+1 : d+1+int(b[d])])
			d += 1 + int(b[d])
		}
		to, _, err := dnsName(b, d)
		if err != nil {
			return nil, err
		}
		out = append(out, fmt.Sprintf("naptr    order %d preference %d  flags %s service %s %s  %s", order, pref, safe(f[0]), safe(f[1]), safe(f[2]), safe(to)))
	}
	return out, nil
}

func (t *tool) naptr(ctx context.Context) ([]string, error) {
	server := t.Server
	if server == "" {
		b, err := os.ReadFile("/etc/resolv.conf")
		if err != nil {
			return nil, err
		}
		for _, l := range strings.Split(string(b), "\n") {
			if f := strings.Fields(l); len(f) >= 2 && f[0] == "nameserver" {
				if a, err := netip.ParseAddr(f[1]); err == nil {
					server = a.String()
					break
				}
			}
		}
		if server == "" {
			return nil, errors.New("this SBC has no name server")
		}
	}
	id := uint16(rand.Uint32()) //nolint:gosec // the id of a question of a tool, not a secret; cut on purpose
	q, err := query(id, t.Host, typeNAPTR)
	if err != nil {
		return nil, err
	}
	var last error
	for range 2 {
		c, err := t.dialer("udp").DialContext(ctx, "udp", net.JoinHostPort(server, "53"))
		if err != nil {
			return nil, err
		}
		b := make([]byte, 4096)
		_ = c.SetDeadline(time.Now().Add(t.wait))
		_, err = c.Write(q)
		n := 0
		if err == nil {
			n, err = c.Read(b)
		}
		_ = c.Close()
		if err != nil {
			last = err
			continue
		}
		return naptrs(b[:n], id)
	}
	return nil, last
}
