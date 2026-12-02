// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"net/netip"
	"regexp"
	"sort"
	"strconv"
)

// The network interfaces of the host and the role each has (docs/NETWORK.md). A configuration without `interfaces` is as it always was: the
// addresses in `listen` and `rtpengine` are used as they are and no role is checked. With them, every address a service uses must be an address of
// a NIC that is allowed to carry it, so the signaling and the media cannot end up on the management network or the HA link by a typing mistake.

// Bounds.
const (
	MaxInterfaces         = 16
	MaxInterfaceAddresses = 8
)

// Roles, kinds and what a service NIC carries.
const (
	RoleManagement = "management"
	RoleService    = "service"
	RoleHA         = "ha"

	KindEthernet = "ethernet"
	KindVLAN     = "vlan"
	KindBond     = "bond"

	CarriesSignaling = "signaling"
	CarriesMedia     = "media"
)

// Interface is one network link: a NIC, a VLAN on a link, or a bond of NICs. A link that only carries others (the NICs of a bond, the parent of a VLAN)
// has no role and no address; the link that has an address has a role.
type Interface struct {
	// Name is the name of the device in the kernel (at most 15 characters). An ethernet link is named as the system names it; a VLAN or a bond is
	// made with this name.
	Name string `json:"name"`
	Kind string `json:"kind"` // ethernet, vlan or bond
	// MAC pins an ethernet link to the NIC with this hardware address, so that it stays the same link when the kernel names the NICs in another order.
	MAC string `json:"mac,omitempty"`
	// Parent and VLANID are for a VLAN: the link it runs on (an ethernet link or a bond) and its tag.
	Parent string `json:"parent,omitempty"`
	VLANID int    `json:"vlan_id,omitempty"`
	// Members and BondMode are for a bond: its ethernet links, and active-backup (the default) or 802.3ad.
	Members  []string `json:"members,omitempty"`
	BondMode string   `json:"bond_mode,omitempty"`
	// Role is management, service or ha; empty for a link that only carries others.
	Role string `json:"role,omitempty"`
	// Carries says what a service link may carry: signaling, media or both (the default).
	Carries []string `json:"carries,omitempty"`
	// Addresses are the link's addresses with their prefix length ("192.0.2.10/24").
	Addresses []string `json:"addresses,omitempty"`
	// Gateway (IPv4) and Gateway6 (IPv6; a link-local address is allowed, a router is normally reached at one) are the next hops of the link's
	// networks. They make a route for the link's own traffic (source routing, with the signaling per link); they are the host's default routes only
	// when DefaultRoute is set, which at most one link does for each address family. The HA link has none.
	Gateway      string `json:"gateway,omitempty"`
	Gateway6     string `json:"gateway6,omitempty"`
	DefaultRoute bool   `json:"default_route,omitempty"`
	MTU          int    `json:"mtu,omitempty"`
}

var (
	ifaceNameRe = regexp.MustCompile(`^[a-z][a-z0-9_.-]{0,14}$`)
	macRe       = regexp.MustCompile(`^[0-9a-f]{2}(:[0-9a-f]{2}){5}$`)
)

// reservedNames are names the kernel or /proc and /sys use for something else.
var reservedNames = map[string]bool{"lo": true, "all": true, "default": true, "bonding_masters": true, "none": true}

// show is a string a caller gave, quoted and cut for an error message.
func show(s string) string {
	if len(s) > 48 {
		s = s[:48] + "..."
	}
	return strconv.Quote(s)
}

// unicast says an address may be one of a link's: not unspecified, loopback, multicast, link-local, in 0.0.0.0/8 or 240.0.0.0/4 (which includes the
// limited broadcast), nor an IPv4-mapped IPv6 address.
func unicast(ip netip.Addr) bool {
	if !ip.IsValid() || ip.Zone() != "" || ip.Is4In6() || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
		return false
	}
	if ip.Is4() {
		b := ip.As4()
		return b[0] != 0 && b[0] < 240
	}
	return true
}

// validateInterfaces checks the layout and, when there is one, that the addresses of the services are on the NICs that may carry them.
func (c Config) validateInterfaces() error {
	ifs := c.Interfaces
	if len(ifs) == 0 {
		return nil
	}
	if len(ifs) > MaxInterfaces {
		return bad("more than %d interfaces", MaxInterfaces)
	}
	byName := map[string]*Interface{}
	macs := map[string]bool{}
	for i := range ifs {
		n := &ifs[i]
		if !ifaceNameRe.MatchString(n.Name) || reservedNames[n.Name] {
			return bad("interface name %s must match %s and not be a name the kernel uses", show(n.Name), ifaceNameRe)
		}
		if byName[n.Name] != nil {
			return bad("interface %q is listed twice", n.Name)
		}
		byName[n.Name] = n
		switch n.Kind {
		case KindEthernet, KindVLAN, KindBond:
		default:
			return bad("interface %q: the kind must be ethernet, vlan or bond", n.Name)
		}
		if n.MAC != "" {
			if n.Kind != KindEthernet || !macRe.MatchString(n.MAC) {
				return bad("interface %q: mac is for an ethernet link and is written as 02:00:00:00:00:01", n.Name)
			}
			if b, _ := strconv.ParseUint(n.MAC[:2], 16, 8); b&1 != 0 || n.MAC == "00:00:00:00:00:00" {
				return bad("interface %q: the mac address must be the unicast address of a NIC", n.Name)
			}
			if macs[n.MAC] {
				return bad("interface %q: the mac address is used by another link", n.Name)
			}
			macs[n.MAC] = true
		}
		if n.Kind != KindVLAN && (n.Parent != "" || n.VLANID != 0) {
			return bad("interface %q: parent and vlan_id are for a vlan", n.Name)
		}
		if n.Kind != KindBond && (len(n.Members) != 0 || n.BondMode != "") {
			return bad("interface %q: members and bond_mode are for a bond", n.Name)
		}
		if n.MTU != 0 && (n.MTU < 576 || n.MTU > 9216) {
			return bad("interface %q: mtu is 576 to 9216", n.Name)
		}
	}
	carried := map[string]string{} // link -> "bond" or "vlan": what it carries for
	// bonds first, so that a VLAN on a bond's member is refused whichever comes first in the list
	for i := range ifs {
		n := &ifs[i]
		if n.Kind != KindBond {
			continue
		}
		if len(n.Members) == 0 || len(n.Members) > MaxInterfaces {
			return bad("interface %q: a bond needs ethernet members", n.Name)
		}
		switch n.BondMode {
		case "", "active-backup", "802.3ad":
		default:
			return bad("interface %q: bond_mode is active-backup or 802.3ad", n.Name)
		}
		seen := map[string]bool{}
		for _, m := range n.Members {
			mi := byName[m]
			if mi == nil || mi.Kind != KindEthernet || seen[m] {
				return bad("interface %q: the member %s must be an ethernet link of this list, listed once", n.Name, show(m))
			}
			if carried[m] != "" {
				return bad("interface %q: the member %q is already used by another link", n.Name, m)
			}
			if mi.MTU != 0 {
				return bad("interface %q: the mtu of a bond is the bond's: %q has its own", n.Name, m)
			}
			seen[m] = true
			carried[m] = "bond"
		}
	}
	tags := map[string]bool{}
	for i := range ifs {
		n := &ifs[i]
		if n.Kind != KindVLAN {
			continue
		}
		p := byName[n.Parent]
		if p == nil || p.Kind == KindVLAN {
			return bad("interface %q: the parent must be an ethernet link or a bond of this list", n.Name)
		}
		if n.VLANID < 1 || n.VLANID > 4094 {
			return bad("interface %q: vlan_id is 1 to 4094", n.Name)
		}
		if carried[p.Name] == "bond" {
			return bad("interface %q: its parent %q is a member of a bond", n.Name, p.Name)
		}
		carried[p.Name] = "vlan"
		if k := p.Name + "/" + strconv.Itoa(n.VLANID); tags[k] {
			return bad("interface %q: the vlan %d on %q is already made by another link", n.Name, n.VLANID, p.Name)
		} else {
			tags[k] = true
		}
		parentMTU := p.MTU
		if parentMTU == 0 {
			parentMTU = 1500
		}
		if n.MTU > parentMTU {
			return bad("interface %q: its mtu %d is larger than its parent's (%d)", n.Name, n.MTU, parentMTU)
		}
	}

	var mgmt, ha, svc int
	owner := map[netip.Addr]string{}
	var prefixes []ifacePrefix
	defaults := map[bool]string{} // address family (true: IPv6) -> the link that has the default route
	for i := range ifs {
		n := &ifs[i]
		hasAddr := len(n.Addresses) != 0
		switch n.Role {
		case "":
			if hasAddr || n.Gateway != "" || n.Gateway6 != "" || len(n.Carries) != 0 || n.DefaultRoute {
				return bad("interface %q: an address, a gateway, carries or default_route needs a role", n.Name)
			}
			continue
		case RoleManagement:
			mgmt++
		case RoleService:
			svc++
		case RoleHA:
			ha++
		default:
			return bad("interface %q: the role is management, service or ha", n.Name)
		}
		if carried[n.Name] != "" {
			return bad("interface %q: a link that carries others (a bond member, the parent of a vlan) has no role", n.Name)
		}
		if !hasAddr {
			return bad("interface %q: a link with a role needs an address", n.Name)
		}
		if len(n.Addresses) > MaxInterfaceAddresses {
			return bad("interface %q: at most %d addresses", n.Name, MaxInterfaceAddresses)
		}
		if n.Role == RoleService {
			if err := checkCarries(n); err != nil {
				return err
			}
		} else if len(n.Carries) != 0 {
			return bad("interface %q: carries is for a service link", n.Name)
		}
		var nets []netip.Prefix
		v4, v6 := false, false
		for _, a := range n.Addresses {
			p, err := netip.ParsePrefix(a)
			if err != nil || !unicast(p.Addr()) {
				return bad("interface %q: the address %s must be a specific unicast address with its prefix length", n.Name, show(a))
			}
			ip := p.Addr()
			if (ip.Is4() && p.Bits() < 8) || (ip.Is6() && p.Bits() < 48) {
				return bad("interface %q: the prefix of %s is too short for a link's network (at least /8 for IPv4 and /48 for IPv6)", n.Name, show(a))
			}
			// not the network's own address, and for IPv4 (prefixes shorter than /31) not the broadcast address of the network
			if p.Bits() < ip.BitLen()-1 && (p.Masked().Addr() == ip || (ip.Is4() && lastAddr(p) == ip)) {
				return bad("interface %q: the address %s is the network's or its broadcast address", n.Name, show(a))
			}
			if prev, dup := owner[ip]; dup {
				return bad("interface %q: the address %s is already on %q", n.Name, ip, prev)
			}
			owner[ip] = n.Name
			nets = append(nets, p.Masked())
			prefixes = append(prefixes, ifacePrefix{n.Name, p.Masked()})
			v4, v6 = v4 || ip.Is4(), v6 || ip.Is6()
		}
		if v6 && effectiveMTU(n, byName) < 1280 {
			return bad("interface %q: the mtu of a link with an IPv6 address is at least 1280 (a vlan without its own has its parent's)", n.Name)
		}
		gateways := 0
		for _, gw := range []struct {
			field, val string
			v6, has    bool
		}{{"gateway", n.Gateway, false, v4}, {"gateway6", n.Gateway6, true, v6}} {
			if gw.val == "" {
				continue
			}
			gateways++
			g, err := netip.ParseAddr(gw.val)
			if err != nil || g.Is6() != gw.v6 || g.Zone() != "" || (!unicast(g) && (g.Is4() || !g.IsLinkLocalUnicast())) {
				return bad("interface %q: %s %s must be a unicast %s address", n.Name, gw.field, show(gw.val), map[bool]string{false: "IPv4", true: "IPv6"}[gw.v6])
			}
			if !gw.has {
				return bad("interface %q: %s needs an address of its family on the link", n.Name, gw.field)
			}
			if n.Role == RoleHA {
				return bad("interface %q: the HA link carries nothing but the HA traffic and has no gateway", n.Name)
			}
			if owner[g] != "" {
				return bad("interface %q: the %s %s is an address of this SBC", n.Name, gw.field, show(gw.val))
			}
			onLink := g.Is6() && g.IsLinkLocalUnicast() // an IPv6 router is normally reached at its link-local address, on the link itself
			for _, np := range nets {
				if np.Addr().Is4() != g.Is4() || !np.Contains(g) {
					continue
				}
				if g == np.Addr() || (g.Is4() && np.Bits() < 31 && g == lastAddr(np)) {
					return bad("interface %q: the %s %s is the network's or its broadcast address", n.Name, gw.field, show(gw.val))
				}
				onLink = true
			}
			if !onLink {
				return bad("interface %q: the %s %s is not on one of the link's networks", n.Name, gw.field, show(gw.val))
			}
			if n.DefaultRoute {
				if prev, dup := defaults[gw.v6]; dup {
					return bad("interface %q: %q already has the default route of this address family", n.Name, prev)
				}
				defaults[gw.v6] = n.Name
			}
		}
		if n.DefaultRoute && gateways == 0 {
			return bad("interface %q: default_route needs a gateway", n.Name)
		}
	}
	if mgmt != 1 {
		return bad("exactly one interface has the role management (there are %d)", mgmt)
	}
	if svc == 0 {
		return bad("at least one interface has the role service")
	}
	if ha > 1 {
		return bad("at most one interface has the role ha")
	}
	// two links in one network are a routing ambiguity: the networks of different links must not overlap
	for i, a := range prefixes {
		for _, b := range prefixes[i+1:] {
			if a.name != b.name && a.net.Addr().Is4() == b.net.Addr().Is4() && (a.net.Contains(b.net.Addr()) || b.net.Contains(a.net.Addr())) {
				return bad("the networks of the interfaces %q and %q (%s and %s) overlap", a.name, b.name, a.net, b.net)
			}
		}
	}
	// the services use the addresses of the links that may carry them
	if !hasAddr(c.ServiceAddresses(CarriesSignaling), c.Listen.Address) {
		return bad("listen address %s is not an address of a service interface that carries signaling", show(c.Listen.Address))
	}
	media := c.ServiceAddresses(CarriesMedia)
	for _, a := range c.RTPEngine.MediaAddresses {
		if !hasAddr(media, a) {
			return bad("media address %s is not an address of a service interface that carries media", show(a))
		}
	}
	return nil
}

// effectiveMTU is the MTU a link will have: its own, else (for a vlan) its parent's, else the default of 1500.
func effectiveMTU(n *Interface, byName map[string]*Interface) int {
	if n.MTU != 0 {
		return n.MTU
	}
	if n.Kind == KindVLAN {
		if p := byName[n.Parent]; p != nil && p.Kind != KindVLAN {
			return effectiveMTU(p, byName)
		}
	}
	return 1500
}

// lastAddr is the last address of an IPv4 prefix: its broadcast address.
func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Masked().Addr().As4()
	host := 32 - p.Bits()
	v := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
	v |= (1 << uint(host)) - 1
	return netip.AddrFrom4([4]byte{byte(v >> 24 & 0xff), byte(v >> 16 & 0xff), byte(v >> 8 & 0xff), byte(v & 0xff)})
}

type ifacePrefix struct {
	name string
	net  netip.Prefix
}

func checkCarries(n *Interface) error {
	seen := map[string]bool{}
	for _, w := range n.Carries {
		if (w != CarriesSignaling && w != CarriesMedia) || seen[w] {
			return bad("interface %q: carries is signaling, media or both, each once", n.Name)
		}
		seen[w] = true
	}
	return nil
}

func hasAddr(list []string, a string) bool {
	ip, err := netip.ParseAddr(CanonicalHost(a))
	if err != nil {
		return false
	}
	for _, s := range list {
		if x, err := netip.ParseAddr(s); err == nil && x == ip {
			return true
		}
	}
	return false
}

func (n Interface) carries(what string) bool {
	if len(n.Carries) == 0 {
		return true // both, by default
	}
	for _, w := range n.Carries {
		if w == what {
			return true
		}
	}
	return false
}

func (c Config) addressesOf(role, carries string) []string {
	var out []string
	for _, n := range c.Interfaces {
		if n.Role != role || (carries != "" && !n.carries(carries)) {
			continue
		}
		for _, a := range n.Addresses {
			if p, err := netip.ParsePrefix(a); err == nil {
				out = append(out, p.Addr().String())
			}
		}
	}
	return out
}

// ManagementAddresses are the addresses of the management link.
func (c Config) ManagementAddresses() []string { return c.addressesOf(RoleManagement, "") }

// HAAddresses are the addresses of the HA link.
func (c Config) HAAddresses() []string { return c.addressesOf(RoleHA, "") }

// ServiceAddresses are the addresses of the service links that may carry what is asked for (signaling or media).
func (c Config) ServiceAddresses(carries string) []string { return c.addressesOf(RoleService, carries) }

// InterfaceNames lists the names of the links, sorted: what the host has to have for the configuration to apply.
func (c Config) InterfaceNames() []string {
	var out []string
	for _, n := range c.Interfaces {
		out = append(out, n.Name)
	}
	sort.Strings(out)
	return out
}
