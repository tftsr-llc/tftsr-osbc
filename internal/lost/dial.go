// SPDX-License-Identifier: AGPL-3.0-only

package lost

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
)

var errAddress = errors.New("the server's name has no address that may be dialled")

var (
	// cloud metadata and platform addresses that are not link-local
	forbiddenHosts = []netip.Addr{
		netip.MustParseAddr("100.100.100.200"), netip.MustParseAddr("168.63.129.16"), netip.MustParseAddr("192.0.0.192"),
		netip.MustParseAddr("255.255.255.255"), netip.MustParseAddr("fd00:ec2::254"),
	}
	thisNetwork = netip.MustParsePrefix("0.0.0.0/8")
	nat64       = netip.MustParsePrefix("64:ff9b::/96")
	v4Compat    = netip.MustParsePrefix("::/96")
	translated  = netip.MustParsePrefix("::ffff:0:0:0/96") // RFC 7915
	localNAT64  = netip.MustParsePrefix("64:ff9b:1::/48")  // RFC 8215: where the IPv4 address sits is the site's choice
	sixToFour   = netip.MustParsePrefix("2002::/16")       // RFC 3056
	teredo      = netip.MustParsePrefix("2001::/32")       // RFC 4380
)

// forbiddenAddr refuses what an ECRF never is: this host, link-local (cloud metadata included), unspecified and multicast.
func forbiddenAddr(a netip.Addr) bool {
	a = a.Unmap()
	if nat64.Contains(a) || translated.Contains(a) {
		b := a.As16()
		return forbiddenAddr(netip.AddrFrom4([4]byte(b[12:])))
	}
	if slices.ContainsFunc(tunnelled(a), forbiddenAddr) {
		return true
	}
	return !a.IsValid() || a.Zone() != "" || a.IsLoopback() || a.IsUnspecified() || a.IsMulticast() || a.IsLinkLocalUnicast() ||
		thisNetwork.Contains(a) || v4Compat.Contains(a) || localNAT64.Contains(a) || slices.Contains(forbiddenHosts, a)
}

// tunnelled returns the IPv4 addresses a tunnel address stands for: a 6to4 router, or a Teredo server and client (whose address is
// written inverted).
func tunnelled(a netip.Addr) []netip.Addr {
	b := a.As16()
	switch {
	case sixToFour.Contains(a):
		return []netip.Addr{netip.AddrFrom4([4]byte(b[2:6]))}
	case teredo.Contains(a):
		return []netip.Addr{netip.AddrFrom4([4]byte(b[4:8])), netip.AddrFrom4([4]byte{^b[12], ^b[13], ^b[14], ^b[15]})}
	}
	return nil
}

func lookup(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

// dial resolves the name once, checks the addresses and connects to a checked one, so that a second answer of the name server cannot
// send the query somewhere else.
func (r *Router) dial(ctx context.Context, network, address string) (net.Conn, error) {
	// the transport keeps dialling after a request gave up: the dial needs its own limit
	ctx, cancel := context.WithTimeout(ctx, r.serverTimeout)
	defer cancel()
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, errAddress
	}
	var addrs []netip.Addr
	if a, perr := netip.ParseAddr(host); perr == nil {
		addrs = []netip.Addr{a}
	} else if addrs, err = r.resolve(ctx, host); err != nil {
		return nil, err
	}
	err = errAddress
	var d net.Dialer
	for _, a := range addrs {
		a = a.Unmap()
		if !r.allowAddr(a) {
			continue
		}
		var c net.Conn
		if c, err = d.DialContext(ctx, network, net.JoinHostPort(a.String(), port)); err == nil {
			return c, nil
		}
	}
	return nil, err
}

// Dialable says whether a LoST server may be at this address: what a Router would connect to.
func Dialable(a netip.Addr) bool { return !forbiddenAddr(a) }
