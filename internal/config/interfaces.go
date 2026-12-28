// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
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
	// virtual are the pair's virtual addresses that live on this link: not part of the model an operator writes (the pair's section names them), worked out by
	// NetworkLinks for what the host's network needs of them (a routing rule, so that what is sent from one goes by the link's table).
	virtual []string
	// Gateway (IPv4) and Gateway6 (IPv6; a link-local address is allowed, a router is normally reached at one) are the next hops of the link's
	// networks. They make a route for the link's own traffic (source routing, with the signaling per link); they are the host's default routes only
	// when DefaultRoute is set, which at most one link does for each address family. The HA link has none.
	Gateway      string `json:"gateway,omitempty"`
	Gateway6     string `json:"gateway6,omitempty"`
	DefaultRoute bool   `json:"default_route,omitempty"`
	MTU          int    `json:"mtu,omitempty"`
	// AllowedSources, HTTPSPort and SSHPort are for the management link: who may reach the management API and SSH through it (addresses or CIDRs, at
	// least one: a management link nobody may reach is refused), and the two ports (8443 and 22 by default). The firewall (docs/NETWORK.md) lets
	// nothing else in on that link.
	AllowedSources []string `json:"allowed_sources,omitempty"`
	HTTPSPort      int      `json:"https_port,omitempty"`
	SSHPort        int      `json:"ssh_port,omitempty"`
}

// Default ports of the management link.
const (
	DefaultHTTPSPort = 8443
	DefaultSSHPort   = 22
)

// HTTPSPortOrDefault is the port of the management API on the management link.
func (n Interface) HTTPSPortOrDefault() int {
	if n.HTTPSPort == 0 {
		return DefaultHTTPSPort
	}
	return n.HTTPSPort
}

// SSHPortOrDefault is the SSH port on the management link.
func (n Interface) SSHPortOrDefault() int {
	if n.SSHPort == 0 {
		return DefaultSSHPort
	}
	return n.SSHPort
}

// Management is the management link, or nil when the configuration has no interfaces.
func (c Config) Management() *Interface {
	for i := range c.Interfaces {
		if c.Interfaces[i].Role == RoleManagement {
			return &c.Interfaces[i]
		}
	}
	return nil
}

// ManagementSources are the allowed sources of the management link as prefixes, in the order given (call it on a validated configuration).
func (n Interface) ManagementSources() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range n.AllowedSources {
		if p, err := parseSourcePrefix(s); err == nil {
			out = append(out, p)
		}
	}
	return out
}

// parseSourcePrefix reads an address or CIDR of who may reach the management link: unicast, no host bits, not wider than /8 (IPv4) or /32 (IPv6),
// the same bound the management API's own -allow has.
func parseSourcePrefix(s string) (netip.Prefix, error) {
	var p netip.Prefix
	if strings.Contains(s, "/") {
		var err error
		if p, err = netip.ParsePrefix(s); err != nil {
			return p, bad("allowed source %s must be an IP address or a CIDR", show(s))
		}
	} else {
		a, err := netip.ParseAddr(s)
		if err != nil {
			return p, bad("allowed source %s must be an IP address or a CIDR", show(s))
		}
		p = netip.PrefixFrom(a, a.BitLen())
	}
	a := p.Addr()
	if !a.IsValid() || a.Zone() != "" || a.Is4In6() || a.IsUnspecified() || a.IsMulticast() || a.IsLoopback() {
		return p, bad("allowed source %s must be a unicast address or network", show(s))
	}
	if p.Masked() != p {
		return p, bad("allowed source %s has host bits set", show(s))
	}
	if (a.Is4() && p.Bits() < 8) || (a.Is6() && p.Bits() < 32) {
		return p, bad("allowed source %s is wider than /8 (IPv4) or /32 (IPv6)", show(s))
	}
	return p, nil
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
		if n.Role == RoleManagement {
			if err := n.validateManagement(); err != nil {
				return err
			}
		} else if len(n.AllowedSources) != 0 || n.HTTPSPort != 0 || n.SSHPort != 0 {
			return bad("interface %q: allowed_sources, https_port and ssh_port are for the management link", n.Name)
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
	for _, a := range c.Listen.All() {
		if !hasAddr(c.ServiceAddresses(CarriesSignaling), a) {
			return bad("listen address %s is not an address of a service interface that carries signaling", show(a))
		}
	}
	media := c.ServiceAddresses(CarriesMedia)
	for _, a := range c.RTPEngine.MediaAddresses {
		if !hasAddr(media, a) {
			return bad("media address %s is not an address of a service interface that carries media", show(a))
		}
	}
	return nil
}

// validateManagement checks what the firewall will let reach the management link.
func (n Interface) validateManagement() error {
	if len(n.AllowedSources) == 0 {
		return bad("interface %q: the management link needs allowed_sources (who may reach the API and SSH); with none nobody could", n.Name)
	}
	if len(n.AllowedSources) > MaxAllowedSources {
		return bad("interface %q: more than %d allowed sources", n.Name, MaxAllowedSources)
	}
	have := map[bool]bool{} // the families (true: IPv6) of the link's addresses
	for _, a := range n.Addresses {
		if p, err := netip.ParsePrefix(a); err == nil {
			have[p.Addr().Is6()] = true
		}
	}
	seen := map[netip.Prefix]bool{}
	for _, s := range n.AllowedSources {
		p, err := parseSourcePrefix(s)
		if err != nil {
			return err
		}
		if !have[p.Addr().Is6()] {
			return bad("interface %q: the allowed source %s is of an address family the link has no address for, so no rule could let it in", n.Name, show(s))
		}
		if seen[p] {
			return bad("interface %q: allowed source %s is listed twice", n.Name, show(s))
		}
		seen[p] = true
	}
	for _, port := range []struct {
		field string
		v     int
	}{{"https_port", n.HTTPSPort}, {"ssh_port", n.SSHPort}} {
		if port.v < 0 || port.v > 65535 {
			return bad("interface %q: %s is 1 to 65535", n.Name, port.field)
		}
		if port.v >= EphemeralPortMin && port.v <= EphemeralPortMax {
			return bad("interface %q: %s %d is in the kernel's ephemeral port range %d-%d: an outgoing connection could take it before the service binds it", n.Name, port.field, port.v, EphemeralPortMin, EphemeralPortMax)
		}
	}
	if n.HTTPSPortOrDefault() == n.SSHPortOrDefault() {
		return bad("interface %q: https_port and ssh_port are the same port", n.Name)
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
		out = append(out, c.virtualAddressesOf(n)...) // the pair's virtual addresses of this link are its addresses too (on the active node)
	}
	return out
}

// virtualAddressesOf are the virtual addresses of the pair that live on a link: the service addresses on a service link, the management address on a management link; the link whose network holds them, with its prefix length.
func (c Config) virtualAddressesOf(n Interface) []string {
	if c.HA == nil || (n.Role != RoleService && n.Role != RoleManagement) {
		return nil
	}
	vips := c.HA.VIPs
	if n.Role == RoleManagement { // the management link holds the management address of the pair, and no service address
		vips = nil
		if c.HA.ManagementVIP != "" {
			vips = []string{c.HA.ManagementVIP}
		}
	}
	var out []string
	for _, s := range vips {
		vp, err := netip.ParsePrefix(s)
		if err != nil {
			continue
		}
		for _, a := range n.Addresses {
			if lp, err := netip.ParsePrefix(a); err == nil && lp.Bits() == vp.Bits() && lp.Masked() == vp.Masked() {
				out = append(out, vp.Addr().String())
				break
			}
		}
	}
	return out
}

// VirtualOnLink are the virtual addresses that NetworkLinks worked out for this link (none for a link of the model as it was written).
func (n Interface) VirtualOnLink() []string { return append([]string(nil), n.virtual...) }

// NetworkLinks are the links of the model as the host's network needs them: with the virtual addresses that live on each.
func (c Config) NetworkLinks() []Interface {
	out := make([]Interface, len(c.Interfaces))
	for i, n := range c.Interfaces {
		n.virtual = c.virtualAddressesOf(n)
		out[i] = n
	}
	return out
}

// linkAddresses are the addresses of a link, canonical, with the virtual addresses that live on it (the node holds them when it is the active one).
func (c Config) linkAddresses(n Interface) []string {
	var out []string
	for _, a := range n.Addresses {
		if p, err := netip.ParsePrefix(a); err == nil {
			out = append(out, p.Addr().String())
		}
	}
	return append(out, c.virtualAddressesOf(n)...)
}

// VirtualAddresses are the virtual addresses of the pair that live on the link n (none for a link that is not a service link, or with no pair).
func (c Config) VirtualAddresses(n Interface) []string { return c.virtualAddressesOf(n) }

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

// trunkReachable says that a trunk with an IP address can be reached from the link its local address is on: it is on the link's network, or the link has a
// gateway of the trunk's family (the default route of a link is through its gateway: a family it has no gateway in has no default route) (the SBC routes what it sends from the link's addresses by the link's own table, with that
// gateway as its default route: slice 4). Without interfaces nothing is known of the links.
func (c Config) trunkReachable(t Trunk, local string) error {
	return c.trunkReachableFrom(t, local, "local address")
}

// trunkReachableFrom is trunkReachable for the link an address of the SBC is on: its local address (its signaling) or its media address (its media).
func (c Config) trunkReachableFrom(t Trunk, local, what string) error {
	if len(c.Interfaces) == 0 {
		return nil
	}
	var link *Interface
	for i := range c.Interfaces {
		if slices.Contains(c.linkAddresses(c.Interfaces[i]), local) {
			link = &c.Interfaces[i]
		}
	}
	if link == nil {
		return nil
	}
	hosts := []string{t.Host}
	for _, a := range c.WithDestinations(t).Alternates {
		hosts = append(hosts, a.Host)
	}
	for _, h := range hosts {
		ip, err := netip.ParseAddr(h)
		if err != nil {
			continue // a name: not known here
		}
		on := false
		for _, a := range link.Addresses {
			if p, err := netip.ParsePrefix(a); err == nil && p.Contains(ip) {
				on = true
			}
		}
		gw := link.Gateway
		if ip.Is6() {
			gw = link.Gateway6
		}
		if !on && gw == "" {
			return bad("trunk %q: %s is not on the network of the link %q its %s %s is on, and that link has no gateway of its family: nothing routes it", t.Name, h, link.Name, what, local)
		}
	}
	return nil
}

// validateMediaLinks says that every SIP address of the SBC has a media address of its family on its link, or there is only one to choose from: the caller's side of
// a call has no setting of its own, and which of several media addresses it gets must not depend on the order they are written in.
func (c Config) validateMediaLinks() error {
	if len(c.Interfaces) == 0 {
		return nil
	}
	for _, a := range c.Listen.All() {
		v6 := strings.Contains(a, ":")
		var cands []string
		for _, m := range c.Realms() {
			if strings.Contains(m, ":") == v6 {
				cands = append(cands, m)
			}
		}
		if len(cands) < 2 {
			continue
		}
		onLink := false
		for _, l := range c.Interfaces {
			own := map[string]bool{}
			has := false
			for _, ad := range c.linkAddresses(l) {
				own[ad] = true
				has = has || ad == a
			}
			if !has {
				continue
			}
			for _, m := range cands {
				onLink = onLink || own[m]
			}
		}
		if !onLink {
			return bad("listen address %s: its link has no media address of its family and there are several elsewhere: put one of them on that link (the caller's media address is the one of its link)", show(a))
		}
	}
	return nil
}
