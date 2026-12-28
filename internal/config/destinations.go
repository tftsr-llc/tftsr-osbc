// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"net"
	"slices"
	"strconv"
	"strings"
)

// Calls to the elements of proxy sets (trunks[].send_to_proxy_sets). An element that is one address (an IP address or a host name) with exactly one port and one
// SIP protocol, the trunk's own transport, is one more address of the trunk: the signalling service treats it as an alternate (WithDestinations), after the
// written ones. What the element is trusted for does not change (trusted.go): the choice says where calls go, never who is believed.

// sipProtocolOf is the SIP protocol of a trunk's transport.
func sipProtocolOf(transport string) Protocols {
	switch transport {
	case "udp":
		return ProtoSIPUDP
	case "tcp":
		return ProtoSIPTCP
	case "tls":
		return ProtoSIPTLS
	}
	return 0
}

// ProxyDestinations are the elements of the trunk's proxy sets that calls are sent to, in the order the sets and elements are written, each address and port once
// and none that is the trunk's own address or one of its alternates. Nothing unless the trunk says so.
func (c Config) ProxyDestinations(t Trunk) []Alternate {
	if !t.SendToProxySets {
		return nil
	}
	key := func(host string, port int) string {
		return net.JoinHostPort(strings.ToLower(CanonicalHost(host)), strconv.Itoa(port))
	}
	seen := []string{key(t.Host, t.Port)}
	for _, a := range t.Alternates {
		seen = append(seen, key(a.Host, a.Port))
	}
	var out []Alternate
	for _, m := range c.Members(t) {
		host := m.Host
		if host == "" {
			host = m.Single()
		}
		if host == "" || len(m.Ports) != 1 || m.Ports[0].From != m.Ports[0].To || m.Protocols&ProtoSIP != sipProtocolOf(t.Transport) {
			continue
		}
		if k := key(host, m.Ports[0].From); !slices.Contains(seen, k) {
			seen = append(seen, k)
			out = append(out, Alternate{Host: host, Port: m.Ports[0].From})
		}
	}
	return out
}

// WithDestinations is the trunk with its destinations in proxy sets added to its alternates: every address calls to it are sent to. It is for what sends, probes
// and watches. It is never for what asks who a packet comes from: an element keeps the port and protocol it is trusted with.
func (c Config) WithDestinations(t Trunk) Trunk {
	if d := c.ProxyDestinations(t); len(d) > 0 {
		t.Alternates = append(slices.Clone(t.Alternates), d...)
	}
	return t
}

// validateProxyDestinations refuses a choice to send calls to proxy sets that cannot work. It runs after validateProxySets.
func (c Config) validateProxyDestinations() error {
	for _, t := range c.Trunks {
		if !t.SendToProxySets {
			continue
		}
		bad := func(format string, args ...any) error {
			return bad("trunk %q send_to_proxy_sets: "+format, append([]any{t.Name}, args...)...)
		}
		n := len(c.ProxyDestinations(t))
		switch {
		case net.ParseIP(t.Host) == nil:
			return bad("a trunk with more than one address needs its host as an IP address")
		case t.DistributionMode() == "weighted":
			return bad("an element has no weight: use another distribution than weighted")
		case n == 0:
			return bad("no element of its proxy sets can be called: an element must be one address or host name (not a network) that is not the trunk's own, with exactly one port and only one SIP protocol, sip-%s", t.Transport)
		case n+len(t.Alternates) > MaxAlternates:
			return bad("%d elements and %d alternates are too many: at most %d together", n, len(t.Alternates), MaxAlternates)
		case t.Transport == "tls" && t.TLSName() == "":
			return bad("a TLS trunk needs tls_server_name, a host name that the certificate of every address names")
		}
	}
	return nil
}
