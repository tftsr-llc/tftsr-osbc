// SPDX-License-Identifier: AGPL-3.0-only

package installer

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// network collects the links. A link is kept only when the configuration with it is one the SBC accepts.
type network struct {
	c     *Console
	nics  []NIC
	links []config.Interface
}

// link asks for one link of the role until the whole network is valid with it.
func (n *network) link(role string) error {
	for {
		links, err := n.one(role)
		if err != nil {
			return err
		}
		if err := check(links); err != nil {
			n.c.Say("  this link does not fit: %s", clean(strings.TrimPrefix(err.Error(), "config: ")))
			n.c.Say("  Enter it again.")
			continue
		}
		n.links = links
		return nil
	}
}

// check validates the links as a configuration. While there is no service link yet, one that is on no port of the machine and in a documentation network the
// others do not use stands in for it.
func check(links []config.Interface) error {
	seen := map[string]bool{}
	for _, l := range links {
		if seen[l.Name] {
			return fmt.Errorf("%s is used without a VLAN already: another link on it needs a VLAN of its own", l.Name)
		}
		seen[l.Name] = true
	}
	if !slices.ContainsFunc(links, func(l config.Interface) bool { return l.Role == config.RoleService }) {
		for _, net := range []string{"203.0.113.1/24", "198.51.100.1/24", "192.0.2.1/24"} {
			p := netip.MustParsePrefix(net)
			if !slices.ContainsFunc(links, func(l config.Interface) bool {
				return slices.ContainsFunc(l.Addresses, func(a string) bool { q, err := netip.ParsePrefix(a); return err == nil && q.Overlaps(p) })
			}) {
				links = append(slices.Clone(links), config.Interface{Name: "standin0", Kind: config.KindEthernet, Role: config.RoleService, Addresses: []string{net}})
				break
			}
		}
	}
	_, err := Answers{Links: links}.Config()
	return err
}

// one asks for a link and returns the links there would be with it.
func (n *network) one(role string) ([]config.Interface, error) {
	links := slices.Clone(n.links)
	n.c.Say("Network ports:")
	for i, p := range n.nics {
		state := "no link"
		if p.Up {
			state = "link up"
		} else if p.Unknown {
			state = "link unknown"
		}
		n.c.Say("  %d  %-10s %s  %s", i+1, clean(p.Name), clean(p.MAC), state)
	}
	ports, err := ask(n.c, "Port (two, like 1,2, make a bond)", n.ports)
	if err != nil {
		return nil, err
	}
	has := func(name string) bool {
		return slices.ContainsFunc(links, func(l config.Interface) bool { return l.Name == name })
	}
	under := config.Interface{Name: ports[0].Name, Kind: config.KindEthernet, MAC: ports[0].MAC}
	known := false
	if len(ports) == 1 {
		// a port of its own that has no role can carry another VLAN
		known = slices.ContainsFunc(links, func(l config.Interface) bool { return l.Name == under.Name && l.Role == "" })
	} else {
		under = config.Interface{Kind: config.KindBond, Members: []string{ports[0].Name, ports[1].Name}}
		slices.Sort(under.Members)
		for _, l := range links {
			if l.Kind == config.KindBond && slices.Equal(l.Members, under.Members) {
				under, known = l, l.Role == ""
			}
		}
		if under.Name == "" {
			for i := 0; ; i++ {
				if name := fmt.Sprintf("bond%d", i); !has(name) {
					under.Name = name
					break
				}
			}
			if under.BondMode, err = ask(n.c, "Bond mode: active-backup, or 802.3ad (LACP, set up on the switch too)", func(s string) (string, error) {
				if s == "" {
					s = "active-backup"
				}
				if s != "active-backup" && s != "802.3ad" {
					return "", errors.New("active-backup or 802.3ad")
				}
				return s, nil
			}); err != nil {
				return nil, err
			}
			for _, p := range ports {
				links = append(links, config.Interface{Name: p.Name, Kind: config.KindEthernet, MAC: p.MAC})
			}
		}
	}
	vlan, err := ask(n.c, "VLAN tag (empty: none)", vlanTag)
	if err != nil {
		return nil, err
	}
	l := under
	if vlan != 0 {
		if !known {
			links = append(links, under)
		}
		name := fmt.Sprintf("%s.%d", under.Name, vlan)
		if len(name) > 15 {
			name = fmt.Sprintf("vlan%d", vlan)
		}
		l = config.Interface{Name: name, Kind: config.KindVLAN, Parent: under.Name, VLANID: vlan}
	} else if known {
		return append(links, l), nil // it carries VLANs already: check says so
	}
	l.Role = role
	addr, err := ask(n.c, "Address with its prefix length, like 10.0.0.5/24", func(s string) (netip.Prefix, error) {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return p, errors.New("an address and its prefix length, like 10.0.0.5/24")
		}
		if p.Addr() == p.Masked().Addr() && p.Bits() < p.Addr().BitLen()-1 {
			return p, errors.New("that is the network, not an address in it")
		}
		return p, nil
	})
	if err != nil {
		return nil, err
	}
	l.Addresses = []string{addr.String()}
	if role != config.RoleHA {
		gw, err := ask(n.c, "Gateway (empty: none)", func(s string) (string, error) {
			if s == "" {
				return "", nil
			}
			a, err := netip.ParseAddr(s)
			near := err == nil && (addr.Contains(a) || a.Is6() && a.IsLinkLocalUnicast() && addr.Addr().Is6())
			if !near || a == addr.Addr() || a.Zone() != "" {
				return "", fmt.Errorf("the gateway is another address in %s", addr.Masked())
			}
			return a.String(), nil
		})
		if err != nil {
			return nil, err
		}
		if addr.Addr().Is6() {
			l.Gateway6 = gw
		} else {
			l.Gateway = gw
		}
		// the first link with a gateway is the host's default route: the management link, when it has one
		l.DefaultRoute = gw != "" && !slices.ContainsFunc(links, func(o config.Interface) bool { return o.DefaultRoute })
	}
	if role == config.RoleManagement {
		if l.AllowedSources, err = ask(n.c, "Who may reach it (networks, separated by commas)", sources); err != nil {
			return nil, err
		}
	}
	return append(links, l), nil
}

func (n *network) ports(s string) ([]NIC, error) {
	f := strings.Split(s, ",")
	if len(f) > 2 {
		return nil, errors.New("one port, or two for a bond")
	}
	var out []NIC
	for _, x := range f {
		i, err := number(strings.TrimSpace(x), len(n.nics))
		if err != nil {
			return nil, err
		}
		if len(out) == 1 && out[0].Name == n.nics[i].Name {
			return nil, errors.New("a bond has two different ports")
		}
		out = append(out, n.nics[i])
	}
	return out, nil
}

// sources reads who may reach the management link. The widths are those of the configuration, said here so that the whole link is not asked again.
func sources(s string) ([]string, error) {
	var out []string
	for _, f := range strings.Split(s, ",") {
		f = strings.TrimSpace(f)
		if a, err := netip.ParseAddr(f); err == nil && a.Zone() == "" && !a.Is4In6() {
			out = append(out, a.String())
			continue
		}
		p, err := netip.ParsePrefix(f)
		if err != nil || p.Addr().Is4In6() || p != p.Masked() {
			return nil, errors.New("give networks like 10.0.0.0/24, or single addresses")
		}
		if (p.Addr().Is4() && p.Bits() < 8) || (p.Addr().Is6() && p.Bits() < 32) {
			return nil, errors.New("that network is too wide: at least /8, or /32 for IPv6")
		}
		out = append(out, p.String())
	}
	return out, nil
}
