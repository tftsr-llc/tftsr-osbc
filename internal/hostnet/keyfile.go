// SPDX-License-Identifier: AGPL-3.0-only

// Package hostnet makes the host's network match the model of the interfaces (docs/NETWORK.md, slice 3): the NetworkManager keyfiles of every link,
// the record of what the SBC made, and the way back when a change cuts the operator off.
//
// This file renders the keyfiles. Everything written comes from parsed values (netip addresses, names that match the name pattern, numbers), never
// from a raw string of the configuration, so a value cannot add a line or a section to a keyfile.
package hostnet

import (
	"crypto/sha1" //nolint:gosec // a name-based UUID (RFC 4122 version 5), not a security use
	"fmt"
	"hash/fnv"
	"net/netip"
	"regexp"
	"sort"
	"strings"

	"github.com/tftsr-llc/tftsr-osbc/internal/config"
)

// FileMode is the mode of a keyfile: NetworkManager ignores a keyfile that others can read.
const FileMode = 0o600

// Dir is where NetworkManager reads the keyfiles of its system connections.
const Dir = "/etc/NetworkManager/system-connections"

// FileName is the keyfile of a link.
func FileName(link string) string { return "osbc-" + link + ".nmconnection" }

var (
	nameRe = regexp.MustCompile(`^[a-z][a-z0-9_.-]{0,14}$`)
	macRe  = regexp.MustCompile(`^[0-9a-f]{2}(:[0-9a-f]{2}){5}$`)
)

// uuidNamespace makes the connection UUIDs of this program its own.
var uuidNamespace = [16]byte{0x6f, 0x73, 0x62, 0x63, 0x2d, 0x68, 0x6f, 0x73, 0x74, 0x6e, 0x65, 0x74, 0x00, 0x00, 0x00, 0x01}

// UUID is the connection UUID of a link: the same every time, different for every name (RFC 4122 version 5).
func UUID(link string) string {
	h := sha1.New() //nolint:gosec // see the import
	h.Write(uuidNamespace[:])
	h.Write([]byte(link))
	b := h.Sum(nil)[:16]
	b[6] = b[6]&0x0f | 0x50
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// Keyfiles renders one keyfile for each link of the model, by file name. An empty model renders none (the host is then left alone).
func Keyfiles(links []config.Interface) (map[string]string, error) {
	out := map[string]string{}
	master := map[string]string{} // member -> its bond
	for _, l := range links {
		for _, m := range l.Members {
			master[m] = l.Name
		}
	}
	tables := routingTables(links)
	for _, l := range links {
		doc, err := keyfile(l, master[l.Name], tables[l.Name])
		if err != nil {
			return nil, err
		}
		out[FileName(l.Name)] = doc
	}
	return out, nil
}

func keyfile(l config.Interface, bond string, table int) (string, error) {
	if !nameRe.MatchString(l.Name) {
		return "", fmt.Errorf("hostnet: the link name %q is not a device name", l.Name)
	}
	for _, s := range l.VirtualOnLink() {
		if a, err := netip.ParseAddr(s); err != nil || a.Zone() != "" || a.String() != s {
			return "", fmt.Errorf("hostnet: link %q: %q is not a virtual address", l.Name, s)
		}
	}
	for _, m := range l.Members {
		if !nameRe.MatchString(m) {
			return "", fmt.Errorf("hostnet: link %q: bad member name", l.Name)
		}
	}
	var b strings.Builder
	typ := map[string]string{config.KindEthernet: "ethernet", config.KindVLAN: "vlan", config.KindBond: "bond"}[l.Kind]
	if typ == "" {
		return "", fmt.Errorf("hostnet: link %q: unknown kind", l.Name)
	}
	fmt.Fprintf(&b, "[connection]\nid=osbc-%s\nuuid=%s\ntype=%s\ninterface-name=%s\nautoconnect=true\n", l.Name, UUID(l.Name), typ, l.Name)
	if bond != "" {
		if !nameRe.MatchString(bond) {
			return "", fmt.Errorf("hostnet: link %q: bad bond name", l.Name)
		}
		fmt.Fprintf(&b, "master=%s\nslave-type=bond\n", bond)
	}
	b.WriteString("\n")
	// [ethernet]: the pinned NIC and the MTU
	if l.MAC != "" || l.MTU != 0 {
		b.WriteString("[ethernet]\n")
		if l.MAC != "" {
			if !macRe.MatchString(l.MAC) {
				return "", fmt.Errorf("hostnet: link %q: bad MAC address", l.Name)
			}
			fmt.Fprintf(&b, "mac-address=%s\n", strings.ToUpper(l.MAC))
		}
		if l.MTU != 0 {
			if l.MTU < 576 || l.MTU > 9216 {
				return "", fmt.Errorf("hostnet: link %q: bad MTU", l.Name)
			}
			fmt.Fprintf(&b, "mtu=%d\n", l.MTU)
		}
		b.WriteString("\n")
	}
	switch l.Kind {
	case config.KindVLAN:
		if !nameRe.MatchString(l.Parent) || l.VLANID < 1 || l.VLANID > 4094 {
			return "", fmt.Errorf("hostnet: link %q: bad VLAN", l.Name)
		}
		fmt.Fprintf(&b, "[vlan]\nid=%d\nparent=%s\nflags=1\n\n", l.VLANID, l.Parent)
	case config.KindBond:
		mode := l.BondMode
		if mode == "" {
			mode = "active-backup"
		}
		if mode != "active-backup" && mode != "802.3ad" {
			return "", fmt.Errorf("hostnet: link %q: bad bond mode", l.Name)
		}
		fmt.Fprintf(&b, "[bond]\nmode=%s\nmiimon=100\n\n", mode)
	}
	for _, fam := range []struct {
		section string
		v6      bool
		gateway string
	}{{"ipv4", false, l.Gateway}, {"ipv6", true, l.Gateway6}} {
		if err := family(&b, l, fam.section, fam.v6, fam.gateway, table); err != nil {
			return "", err
		}
	}
	return b.String(), nil
}

// family writes the [ipv4] or [ipv6] section: the addresses by hand (never DHCP or router advertisements), the gateway with the first address, and
// never-default on every link but the one that has the default route (a connection with a gateway would otherwise be a candidate for it).
func family(b *strings.Builder, l config.Interface, section string, v6 bool, gateway string, table int) error {
	var addrs []netip.Prefix
	for _, a := range l.Addresses {
		p, err := netip.ParsePrefix(a)
		if err != nil || p.Addr().Zone() != "" || p.Addr().Is6() != v6 {
			if err != nil || p.Addr().Zone() != "" {
				return fmt.Errorf("hostnet: link %q: %q is not an address with its prefix length", l.Name, a)
			}
			continue
		}
		addrs = append(addrs, p)
	}
	fmt.Fprintf(b, "[%s]\n", section)
	if len(addrs) == 0 {
		b.WriteString("method=disabled\n")
		if !v6 {
			b.WriteString("never-default=true\n")
		}
		b.WriteString("\n")
		return nil
	}
	b.WriteString("method=manual\n")
	for i, p := range addrs {
		line := fmt.Sprintf("address%d=%s", i+1, p)
		if i == 0 && gateway != "" {
			g, err := netip.ParseAddr(gateway)
			if err != nil || g.Is6() != v6 || g.Zone() != "" {
				return fmt.Errorf("hostnet: link %q: %q is not a gateway of this family", l.Name, gateway)
			}
			line += "," + g.String()
		}
		b.WriteString(line + "\n")
	}
	b.WriteString("ignore-auto-routes=true\nignore-auto-dns=true\n")
	if !l.DefaultRoute {
		b.WriteString("never-default=true\n")
	}
	if table != 0 && gateway != "" {
		// the link's own default route, in a table of its own, and what the SBC sends from an address of the link goes by that table: a link that is not
		// the host's default route answers and calls by its own gateway. (The connected route stays in the main table, so the link's network is reached from
		// anywhere, and an address with no route in the table falls through to the main one.)
		g, err := netip.ParseAddr(gateway)
		if err != nil {
			return fmt.Errorf("hostnet: link %q: %q is not a gateway", l.Name, gateway)
		}
		dflt := "0.0.0.0/0"
		if v6 {
			dflt = "::/0"
		}
		fmt.Fprintf(b, "route1=%s,%s\nroute1_options=table=%d\n", dflt, g, table)
		// the link's own networks are in the table too: a default route alone would send even what is for a neighbour on the link through the gateway
		// (a stateful gateway then sees half of every conversation)
		seen := map[netip.Prefix]bool{}
		n := 1
		for _, p := range addrs {
			if net := p.Masked(); !seen[net] {
				seen[net] = true
				n++
				fmt.Fprintf(b, "route%d=%s\nroute%d_options=table=%d\n", n, net, n, table)
			}
		}
		n = len(addrs)
		for i, p := range addrs {
			fmt.Fprintf(b, "routing-rule%d=priority %d from %s/%d table %d\n", i+1, RulePriority, p.Addr(), p.Addr().BitLen(), table)
		}
		// the pair's virtual addresses of this link (held by the HA service, not by the connection): what is sent from one goes by the link's table too
		for _, s := range l.VirtualOnLink() {
			a, err := netip.ParseAddr(s)
			if err != nil || a.Zone() != "" {
				return fmt.Errorf("hostnet: link %q: %q is not a virtual address", l.Name, s)
			}
			if a.Is6() != v6 {
				continue
			}
			n++
			fmt.Fprintf(b, "routing-rule%d=priority %d from %s/%d table %d\n", n, RulePriority, a, a.BitLen(), table)
		}
	}
	if v6 {
		b.WriteString("addr-gen-mode=eui64\n")
	}
	b.WriteString("\n")
	return nil
}

// RulePriority is the priority of the routing rules of the links: before the main table's (32766), and away from the low numbers that other software takes.
const RulePriority = 10000

// The routing tables of the links are numbers from tableBase to tableBase+tableSpan-1: well above the ones operators and the system use (the system's are
// 253 to 255, an operator's usually a few hundred at most). Each is derived from the name of the link, so that adding or reordering links does not renumber
// the others (a renumbering would give two links the same table for a moment).
const (
	tableBase = 28000
	tableSpan = 2000
)

// routingTables gives a table of its own to every link that has a role, a gateway and is not the default route (the main table is the default route
// link's), in the order of the model.
func routingTables(links []config.Interface) map[string]int {
	out := map[string]int{}
	taken := map[int]bool{}
	var names []string
	for _, l := range links {
		if l.Role != "" && !l.DefaultRoute && (l.Gateway != "" || l.Gateway6 != "") {
			names = append(names, l.Name)
		}
	}
	sort.Strings(names) // two names with the same number: the first in name order keeps it, the other takes the next free
	for _, n := range names {
		h := fnv.New32a()
		_, _ = h.Write([]byte(n))
		t := tableBase + int(h.Sum32()%tableSpan)
		for taken[t] {
			t = tableBase + (t-tableBase+1)%tableSpan
		}
		taken[t] = true
		out[n] = t
	}
	return out
}
